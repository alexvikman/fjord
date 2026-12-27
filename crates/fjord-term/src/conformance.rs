//! Strict VT / ECMA-48 conformance extensions layered cleanly over `alacritty_terminal`:
//! - `DECSTR` (`CSI ! p`) — Soft Terminal Reset preserving screen contents, scrollback, and live cursor.
//! - `DECRQSS` (`DCS $ q <Pt> ST`) — Request Selection or Setting for SGR (`m`), `DECSTBM` (`r`),
//!   `DECSCUSR` (` q`), `DECSCA` (`"q`), and `DECSCL` (`"p`), plus `0$r` for unsupported queries.
//! - Exact mid-chunk byte-order dispatch so sequences such as
//!   `SGR -> DECRQSS -> DECSTR -> DECRQSS` observe exact state transitions even when split across
//!   arbitrary PTY/SSH read boundaries.

use std::sync::atomic::{AtomicU8, Ordering};

use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{
    self, Attr, CharsetIndex, Color as AnsiColor, CursorShape, Handler, Mode, NamedColor,
    NamedMode, NamedPrivateMode, PrivateMode, StandardCharset,
};
use parking_lot::Mutex;

use crate::LineWidthAttr;
use crate::grapheme::{FjordTermHandler, GraphemeState};

const MAX_EXT_CSI_BUF: usize = 64;
const MAX_EXT_DCS_BUF: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ExtScanState {
    #[default]
    Ground,
    Esc,
    EscIntermediate,
    Csi,
    Osc,
    SosPmApc,
    Dcs,
    DcsEsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RectOpKind {
    Fill,
    Erase,
    SelectiveErase,
    Copy,
    ChangeAttrs,
    ReverseAttrs,
}

#[derive(Debug, PartialEq, Eq)]
enum InlineExtEvent {
    SoftReset,
    Decrqss(Vec<u8>),
    RectOp {
        kind: RectOpKind,
        params: Vec<Option<usize>>,
    },
    /// `DECSCA` (`CSI Ps " q`): `Some(1)` protects subsequent characters; `0` / `2` / `None` unprotects.
    Decsca(Option<usize>),
    /// `DECSEL` (`CSI ? Ps K`): selective erase in line (skips `DECSCA`-protected cells).
    SelectiveEraseLine(usize),
    /// `DECSED` (`CSI ? Ps J`): selective erase in display (skips `DECSCA`-protected cells).
    SelectiveEraseDisplay(usize),
    /// `DECSLRM` (`CSI Pl ; Pr s`): set left and right margins when `DECLRMM` (`?69`) is enabled.
    Decslrm(Option<usize>, Option<usize>),
    /// `DECIC` (`CSI Pn ' }`): insert columns within active margins.
    InsertCols(usize),
    /// `DECDC` (`CSI Pn ' ~`): delete columns within active margins.
    DeleteCols(usize),
    /// VT100 double-width / double-height line attribute (`ESC # 3/4/5/6`).
    LineAttr(LineWidthAttr),
}

/// Persistent streaming state for inline protocol extensions (`DECSTR`, `DECRQSS`, `DECSCA`,
/// `DECSEL`/`DECSED`, `DECSLRM`, `DECIC`/`DECDC`, `DECDWL`/`DECDHL`, and VT420 rect ops)
/// executed in exact byte-stream order alongside `vte::ansi::Processor`.
///
/// Uses strictly 7-bit `ESC` introducers so UTF-8 continuation bytes (`0x80..=0xBF`,
/// including `0x90`, `0x9B`, `0x9C`, `0x9D`, `0x9F` in emojis and Cyrillic/Unicode text)
/// can never trigger false control-sequence transitions.
#[derive(Debug)]
pub(crate) struct InlineExtState {
    state: ExtScanState,
    esc_inter: u8,
    csi_buf: Vec<u8>,
    csi_overflow: bool,
    dcs_buf: Vec<u8>,
    dcs_overflow: bool,
    vte_ground_clean: bool,
}

impl Default for InlineExtState {
    fn default() -> Self {
        Self::new()
    }
}

impl InlineExtState {
    pub(crate) fn new() -> Self {
        Self {
            state: ExtScanState::Ground,
            esc_inter: 0,
            csi_buf: Vec::with_capacity(MAX_EXT_CSI_BUF),
            csi_overflow: false,
            dcs_buf: Vec::with_capacity(MAX_EXT_DCS_BUF),
            dcs_overflow: false,
            vte_ground_clean: true,
        }
    }

    #[inline]
    pub(crate) fn is_ground(&self) -> bool {
        self.state == ExtScanState::Ground
    }

    fn enter_esc(&mut self, b: u8) {
        self.esc_inter = 0;
        match b {
            b'[' => {
                self.csi_buf.clear();
                self.csi_overflow = false;
                self.state = ExtScanState::Csi;
            }
            b'P' => {
                self.dcs_buf.clear();
                self.dcs_overflow = false;
                self.state = ExtScanState::Dcs;
            }
            b']' => {
                self.state = ExtScanState::Osc;
            }
            b'_' | b'^' | b'X' => {
                self.state = ExtScanState::SosPmApc;
            }
            0x1b => {
                self.state = ExtScanState::Esc;
            }
            0x20..=0x2f => {
                self.esc_inter = b;
                self.state = ExtScanState::EscIntermediate;
            }
            _ => {
                self.state = ExtScanState::Ground;
            }
        }
    }

    fn feed_byte(&mut self, b: u8) -> Option<InlineExtEvent> {
        if (b == 0x18 || b == 0x1a) && self.state != ExtScanState::Ground {
            self.esc_inter = 0;
            self.csi_buf.clear();
            self.csi_overflow = false;
            self.dcs_buf.clear();
            self.dcs_overflow = false;
            self.state = ExtScanState::Ground;
            return None;
        }

        match self.state {
            ExtScanState::Ground => {
                if b == 0x1b {
                    self.state = ExtScanState::Esc;
                }
            }
            ExtScanState::Esc => {
                self.enter_esc(b);
            }
            ExtScanState::EscIntermediate => match b {
                0x1b => {
                    self.esc_inter = 0;
                    self.state = ExtScanState::Esc;
                }
                0x20..=0x2f => {
                    self.esc_inter = b;
                }
                0x30..=0x7e => {
                    let event = if self.esc_inter == b'#' {
                        match b {
                            b'3' => Some(InlineExtEvent::LineAttr(LineWidthAttr::DoubleHeightTop)),
                            b'4' => Some(InlineExtEvent::LineAttr(LineWidthAttr::DoubleHeightBottom)),
                            b'5' => Some(InlineExtEvent::LineAttr(LineWidthAttr::Single)),
                            b'6' => Some(InlineExtEvent::LineAttr(LineWidthAttr::DoubleWidth)),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    self.esc_inter = 0;
                    self.state = ExtScanState::Ground;
                    return event;
                }
                _ => {}
            },
            ExtScanState::Csi => match b {
                0x1b => {
                    self.csi_buf.clear();
                    self.csi_overflow = false;
                    self.state = ExtScanState::Esc;
                }
                0x40..=0x7e => {
                    let event = if !self.csi_overflow {
                        if self.csi_buf == b"!" && b == b'p' {
                            Some(InlineExtEvent::SoftReset)
                        } else if let Some(param_bytes) = self.csi_buf.strip_suffix(b"$") {
                            let kind = match b {
                                b'x' => Some(RectOpKind::Fill),
                                b'z' => Some(RectOpKind::Erase),
                                b'{' => Some(RectOpKind::SelectiveErase),
                                b'v' => Some(RectOpKind::Copy),
                                b'r' => Some(RectOpKind::ChangeAttrs),
                                b't' => Some(RectOpKind::ReverseAttrs),
                                _ => None,
                            };
                            kind.and_then(|k| {
                                parse_csi_numeric_params(param_bytes).map(|params| {
                                    InlineExtEvent::RectOp { kind: k, params }
                                })
                            })
                        } else if b == b'q'
                            && let Some(param_bytes) = self.csi_buf.strip_suffix(b"\"")
                        {
                            parse_csi_numeric_params(param_bytes).map(|params| {
                                InlineExtEvent::Decsca(params.first().copied().flatten())
                            })
                        } else if matches!(b, b'K' | b'J')
                            && let Some(param_bytes) = self.csi_buf.strip_prefix(b"?")
                        {
                            parse_csi_numeric_params(param_bytes).map(|params| {
                                let mode = params.first().copied().flatten().unwrap_or(0);
                                if b == b'K' {
                                    InlineExtEvent::SelectiveEraseLine(mode)
                                } else {
                                    InlineExtEvent::SelectiveEraseDisplay(mode)
                                }
                            })
                        } else if matches!(b, b'}' | b'~')
                            && let Some(param_bytes) = self.csi_buf.strip_suffix(b"'")
                        {
                            parse_csi_numeric_params(param_bytes).map(|params| {
                                let count = params.first().copied().flatten().unwrap_or(1).max(1);
                                if b == b'}' {
                                    InlineExtEvent::InsertCols(count)
                                } else {
                                    InlineExtEvent::DeleteCols(count)
                                }
                            })
                        } else if b == b's'
                            && !self.csi_buf.starts_with(b"?")
                            && !self.csi_buf.starts_with(b">")
                        {
                            parse_csi_numeric_params(&self.csi_buf).map(|params| {
                                InlineExtEvent::Decslrm(
                                    params.first().copied().flatten(),
                                    params.get(1).copied().flatten(),
                                )
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    self.csi_buf.clear();
                    self.csi_overflow = false;
                    self.state = ExtScanState::Ground;
                    return event;
                }
                0x20..=0x3f => {
                    if self.csi_buf.len() < MAX_EXT_CSI_BUF {
                        self.csi_buf.push(b);
                    } else {
                        self.csi_overflow = true;
                    }
                }
                _ => {}
            },
            ExtScanState::Osc => match b {
                0x07 => self.state = ExtScanState::Ground,
                0x1b => self.state = ExtScanState::Esc,
                _ => {}
            },
            ExtScanState::SosPmApc => {
                if b == 0x1b {
                    self.state = ExtScanState::Esc;
                }
            }
            ExtScanState::Dcs => match b {
                0x1b => self.state = ExtScanState::DcsEsc,
                _ => {
                    if self.dcs_buf.len() < MAX_EXT_DCS_BUF {
                        self.dcs_buf.push(b);
                    } else {
                        self.dcs_overflow = true;
                    }
                }
            },
            ExtScanState::DcsEsc => {
                if b == b'\\' {
                    let event = if !self.dcs_overflow {
                        self.dcs_buf
                            .strip_prefix(b"$q")
                            .map(|q| InlineExtEvent::Decrqss(q.to_vec()))
                    } else {
                        None
                    };
                    self.dcs_buf.clear();
                    self.dcs_overflow = false;
                    self.state = ExtScanState::Ground;
                    return event;
                }
                self.dcs_buf.clear();
                self.dcs_overflow = false;
                self.enter_esc(b);
            }
        }
        None
    }
}

/// Apply `DECSTR` (`CSI ! p`) — DEC Soft Terminal Reset.
///
/// Resets terminal modes, scrolling margins, SGR attributes, character sets, saved cursor
/// (`DECSC`), cursor style (`DECSCUSR`), and DEC Mode 2027 without clearing screen contents,
/// scrollback history, or moving the live cursor.
pub(crate) fn apply_soft_reset<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    modify_other_keys: Option<&AtomicU8>,
) {
    let live_point = term.grid().cursor.point;
    let live_needs_wrap = term.grid().cursor.input_needs_wrap;

    // Reset standard VT/DEC modes.
    term.set_private_mode(PrivateMode::Named(NamedPrivateMode::ShowCursor));
    term.set_private_mode(PrivateMode::Named(NamedPrivateMode::LineWrap));
    term.unset_private_mode(PrivateMode::Named(NamedPrivateMode::Origin));
    term.unset_private_mode(PrivateMode::Named(NamedPrivateMode::CursorKeys));
    term.unset_mode(Mode::Named(NamedMode::Insert));
    term.unset_mode(Mode::Named(NamedMode::LineFeedNewLine));
    term.unset_keypad_application_mode();

    // Reset scroll margins (`DECSTBM`) to full screen while keeping live cursor position intact.
    term.set_scrolling_region(1, None);
    {
        let grid = term.grid_mut();
        grid.cursor.point = live_point;
        grid.cursor.input_needs_wrap = live_needs_wrap;
    }

    // Reset active SGR graphic rendition, hyperlinks, and character sets.
    term.terminal_attribute(Attr::Reset);
    term.set_hyperlink(None);
    term.configure_charset(CharsetIndex::G0, StandardCharset::Ascii);
    term.configure_charset(CharsetIndex::G1, StandardCharset::Ascii);
    term.configure_charset(CharsetIndex::G2, StandardCharset::Ascii);
    term.configure_charset(CharsetIndex::G3, StandardCharset::Ascii);
    term.set_active_charset(CharsetIndex::G0);

    // Reset DECSC saved cursor to home `(0, 0)` with default attributes & charsets.
    term.grid_mut().saved_cursor = Default::default();

    // Reset DECSCUSR cursor style back to configured default.
    term.set_cursor_style(None);

    // Reset DEC Mode 2027, `DECLRMM`/`DECSLRM`, `DECSCA` active flag, and `modifyOtherKeys`
    // while preserving screen contents, existing protected cells, and line width attributes.
    grapheme.reset_soft();
    if let Some(mok) = modify_other_keys {
        mok.store(0, Ordering::Release);
    }
}

/// Format a `DECRQSS` (`DCS $ q <Pt> ST`) reply for the current terminal state.
pub(crate) fn format_decrqss_reply<T: EventListener>(
    term: &Term<T>,
    grapheme: &GraphemeState,
    resize_gen: u64,
    query: &[u8],
) -> Vec<u8> {
    match query {
        // SGR — Select Graphic Rendition (`CSI ... m`)
        b"m" => {
            let sgr = format_active_sgr(term);
            format!("\x1bP1$r{sgr}m\x1b\\").into_bytes()
        }
        // DECSTBM — Set Top and Bottom Margins (`CSI top ; bottom r`)
        b"r" => {
            let (top, bottom) = grapheme.effective_scroll_region(term.screen_lines(), resize_gen);
            format!("\x1bP1$r{top};{bottom}r\x1b\\").into_bytes()
        }
        // DECSLRM — Set Left and Right Margins (`CSI left ; right s`, valid when `DECLRMM` is set)
        b"s" => {
            if grapheme.declrmm() {
                let (left, right) = grapheme.effective_lr_margins(term.columns(), resize_gen);
                format!("\x1bP1$r{left};{right}s\x1b\\").into_bytes()
            } else {
                b"\x1bP0$r\x1b\\".to_vec()
            }
        }
        // DECSCUSR — Set Cursor Style (`CSI Ps SP q`)
        b" q" => {
            let style = term.cursor_style();
            let code = match (style.shape, style.blinking) {
                (CursorShape::Block, true) => 1,
                (CursorShape::Block, false) => 2,
                (CursorShape::Underline, true) => 3,
                (CursorShape::Underline, false) => 4,
                (CursorShape::Beam, true) => 5,
                (CursorShape::Beam, false) => 6,
                (CursorShape::HollowBlock | CursorShape::Hidden, _) => 2,
            };
            format!("\x1bP1$r{code} q\x1b\\").into_bytes()
        }
        // DECSCA — Select Character Protection Attribute (`1` = protected, `0` = erasable)
        b"\"q" => {
            let ps = if grapheme.decsca_protected() { 1 } else { 0 };
            format!("\x1bP1$r{ps}\"q\x1b\\").into_bytes()
        }
        // DECSCL — Conformance Level (VT220, 7-bit C1 controls)
        b"\"p" => b"\x1bP1$r62;1\"p\x1b\\".to_vec(),
        // Unsupported setting query -> invalid request (`0$r`)
        _ => b"\x1bP0$r\x1b\\".to_vec(),
    }
}

fn format_active_sgr<T: EventListener>(term: &Term<T>) -> String {
    let template = &term.grid().cursor.template;
    let flags = template.flags;
    let mut parts: Vec<String> = Vec::with_capacity(8);
    parts.push("0".to_string());

    if flags.contains(Flags::BOLD) {
        parts.push("1".to_string());
    }
    if flags.contains(Flags::DIM) {
        parts.push("2".to_string());
    }
    if flags.contains(Flags::ITALIC) {
        parts.push("3".to_string());
    }
    if flags.contains(Flags::UNDERLINE) {
        parts.push("4".to_string());
    } else if flags.contains(Flags::DOUBLE_UNDERLINE) {
        parts.push("4:2".to_string());
    } else if flags.contains(Flags::UNDERCURL) {
        parts.push("4:3".to_string());
    } else if flags.contains(Flags::DOTTED_UNDERLINE) {
        parts.push("4:4".to_string());
    } else if flags.contains(Flags::DASHED_UNDERLINE) {
        parts.push("4:5".to_string());
    }
    if flags.contains(Flags::INVERSE) {
        parts.push("7".to_string());
    }
    if flags.contains(Flags::HIDDEN) {
        parts.push("8".to_string());
    }
    if flags.contains(Flags::STRIKEOUT) {
        parts.push("9".to_string());
    }

    push_sgr_color(&mut parts, template.fg, true);
    push_sgr_color(&mut parts, template.bg, false);

    if let Some(ul_color) = template.underline_color() {
        match ul_color {
            AnsiColor::Indexed(idx) => parts.push(format!("58;5;{idx}")),
            AnsiColor::Spec(rgb) => parts.push(format!("58;2;{};{};{}", rgb.r, rgb.g, rgb.b)),
            AnsiColor::Named(named) => {
                if let Some(idx) = named_to_ansi_index(named) {
                    parts.push(format!("58;5;{idx}"));
                }
            }
        }
    }

    parts.join(";")
}

fn push_sgr_color(parts: &mut Vec<String>, color: AnsiColor, is_fg: bool) {
    let base_normal = if is_fg { 30 } else { 40 };
    let base_bright = if is_fg { 90 } else { 100 };
    let ext_code = if is_fg { 38 } else { 48 };
    match color {
        AnsiColor::Named(named) => {
            if let Some(idx) = named_to_ansi_index(named) {
                if idx < 8 {
                    parts.push((base_normal + idx).to_string());
                } else {
                    parts.push((base_bright + (idx - 8)).to_string());
                }
            }
        }
        AnsiColor::Indexed(idx) => {
            parts.push(format!("{ext_code};5;{idx}"));
        }
        AnsiColor::Spec(rgb) => {
            parts.push(format!("{ext_code};2;{};{};{}", rgb.r, rgb.g, rgb.b));
        }
    }
}

fn named_to_ansi_index(named: NamedColor) -> Option<u8> {
    match named {
        NamedColor::Black => Some(0),
        NamedColor::Red => Some(1),
        NamedColor::Green => Some(2),
        NamedColor::Yellow => Some(3),
        NamedColor::Blue => Some(4),
        NamedColor::Magenta => Some(5),
        NamedColor::Cyan => Some(6),
        NamedColor::White => Some(7),
        NamedColor::BrightBlack => Some(8),
        NamedColor::BrightRed => Some(9),
        NamedColor::BrightGreen => Some(10),
        NamedColor::BrightYellow => Some(11),
        NamedColor::BrightBlue => Some(12),
        NamedColor::BrightMagenta => Some(13),
        NamedColor::BrightCyan => Some(14),
        NamedColor::BrightWhite => Some(15),
        _ => None,
    }
}

/// Shared per-chunk context passed into `InlineExtState::advance_term`.
pub(crate) struct AdvanceContext<'a> {
    pub(crate) grapheme: &'a mut GraphemeState,
    pub(crate) dynamic_colors: Option<&'a Mutex<Colors>>,
    pub(crate) modify_other_keys: Option<&'a AtomicU8>,
    pub(crate) resize_gen: u64,
    /// True when the upstream protocol scanner and OSC guard were in Ground state before this chunk.
    pub(crate) vte_starts_ground: bool,
    /// True when the upstream protocol scanner and OSC guard are in Ground state after this chunk.
    pub(crate) vte_ends_ground: bool,
}

impl InlineExtState {
    /// Advance `vte::ansi::Processor` over a segment using the resumable Ground-state bulk fast
    /// path whenever `vte` is in `Ground`, stepping over single unsupported sequences or C0 controls
    /// and immediately resuming bulk processing for the rest of the segment.
    fn advance_segment_resumable<T: EventListener>(
        &mut self,
        parser: &mut ansi::Processor,
        term: &mut Term<T>,
        ctx: &mut AdvanceContext<'_>,
        seg: &[u8],
        seg_starts_ground: bool,
        seg_ends_ground: bool,
    ) {
        if seg.is_empty() {
            return;
        }
        if !self.vte_ground_clean || !seg_starts_ground {
            let mut handler = FjordTermHandler::with_context(
                term,
                ctx.grapheme,
                ctx.dynamic_colors,
                ctx.modify_other_keys,
                ctx.resize_gen,
            );
            parser.advance(&mut handler, seg);
            self.vte_ground_clean = seg_ends_ground && std::str::from_utf8(seg).is_ok();
            return;
        }

        let mut pos = 0usize;
        while pos < seg.len() {
            let n = crate::fast_path::advance_ground_bulk(
                term,
                ctx.grapheme,
                ctx.resize_gen,
                &seg[pos..],
            );
            pos += n;
            if pos >= seg.len() {
                self.vte_ground_clean = true;
                return;
            }

            let b = seg[pos];
            if b == 0x1b {
                if let Some((seq_len, is_vte_noop)) =
                    crate::fast_path::find_single_7bit_sequence_end(&seg[pos..])
                {
                    if !is_vte_noop {
                        let seq = &seg[pos..pos + seq_len];
                        let mut handler = FjordTermHandler::with_context(
                            term,
                            ctx.grapheme,
                            ctx.dynamic_colors,
                            ctx.modify_other_keys,
                            ctx.resize_gen,
                        );
                        parser.advance(&mut handler, seq);
                        if std::str::from_utf8(seq).is_err() {
                            // Unlikely invalid UTF-8 inside an OSC: conservatively hand tail to `vte`.
                            pos += seq_len;
                            if pos < seg.len() {
                                let tail = &seg[pos..];
                                let mut handler = FjordTermHandler::with_context(
                                    term,
                                    ctx.grapheme,
                                    ctx.dynamic_colors,
                                    ctx.modify_other_keys,
                                    ctx.resize_gen,
                                );
                                parser.advance(&mut handler, tail);
                                self.vte_ground_clean =
                                    seg_ends_ground && std::str::from_utf8(tail).is_ok();
                            } else {
                                self.vte_ground_clean = seg_ends_ground;
                            }
                            return;
                        }
                    }
                    pos += seq_len;
                    continue;
                }
                // Trailing incomplete escape sequence at end of chunk: feed tail to `vte`.
                let tail = &seg[pos..];
                let mut handler = FjordTermHandler::with_context(
                    term,
                    ctx.grapheme,
                    ctx.dynamic_colors,
                    ctx.modify_other_keys,
                    ctx.resize_gen,
                );
                parser.advance(&mut handler, tail);
                self.vte_ground_clean = seg_ends_ground && std::str::from_utf8(tail).is_ok();
                return;
            }

            if b < 0x20 || b == 0x7f {
                // Single C0/DEL control (`\t`, `\x08`, `\x07`, etc.) keeps `vte` in Ground.
                let mut handler = FjordTermHandler::with_context(
                    term,
                    ctx.grapheme,
                    ctx.dynamic_colors,
                    ctx.modify_other_keys,
                    ctx.resize_gen,
                );
                parser.advance(&mut handler, &seg[pos..pos + 1]);
                pos += 1;
                continue;
            }

            // Remaining bytes could not use fast path (e.g. `mode_2027`, `DECSCA`, `IRM`,
            // active `OSC 8` hyperlink, non-ASCII charset, or invalid UTF-8): hand tail to `vte`.
            let tail = &seg[pos..];
            let mut handler = FjordTermHandler::with_context(
                term,
                ctx.grapheme,
                ctx.dynamic_colors,
                ctx.modify_other_keys,
                ctx.resize_gen,
            );
            parser.advance(&mut handler, tail);
            self.vte_ground_clean = seg_ends_ground && std::str::from_utf8(tail).is_ok();
            return;
        }
        self.vte_ground_clean = true;
    }

    /// Advance `vte::ansi::Processor` over `bytes` with `FjordTermHandler`, executing inline
    /// conformance extensions (`DECSTR`, `DECRQSS`, `DECSCA`, `DECSEL`/`DECSED`, `DECSLRM`,
    /// `DECIC`/`DECDC`, `DECDWL`/`DECDHL`/`DECSWL`, and VT420 rect ops) at exact byte positions.
    ///
    /// Uses SIMD skipping in `Ground`/`Osc`/`SosPmApc`/overflowed `Dcs`, and automatically
    /// re-enters the Ground-state bulk fast path as soon as a split prefix sequence returns to
    /// `Ground` — keeping throughput high across arbitrary PTY/SSH chunk boundaries.
    pub(crate) fn advance_term<T, F>(
        &mut self,
        parser: &mut ansi::Processor,
        term: &mut Term<T>,
        mut ctx: AdvanceContext<'_>,
        hint_has_ext: bool,
        bytes: &[u8],
        emit_reply: &mut F,
    ) where
        T: EventListener,
        F: FnMut(Vec<u8>),
    {
        if bytes.is_empty() {
            return;
        }

        // Fast path: skip inline extension scanning when no extensions or partial tails exist.
        if self.is_ground() && (!hint_has_ext || memchr::memchr(0x1b, bytes).is_none()) {
            let starts_ground = ctx.vte_starts_ground;
            let ends_ground = ctx.vte_ends_ground;
            self.advance_segment_resumable(
                parser,
                term,
                &mut ctx,
                bytes,
                starts_ground,
                ends_ground,
            );
            return;
        }

        let mut segment_start = 0usize;
        let mut seg_starts_ground = self.is_ground() && ctx.vte_starts_ground;
        let mut idx = 0usize;

        while idx < bytes.len() {
            // SIMD/slice fast-skip inside states that cannot emit an inline extension until `ESC`/terminator.
            match self.state {
                ExtScanState::Ground => {
                    let Some(rel) = memchr::memchr(0x1b, &bytes[idx..]) else {
                        break;
                    };
                    idx += rel;
                    // Inline hot CSI fast-skip directly from Ground when the sequence cannot be
                    // an inline conformance extension (standard `m`/`H`/`f`/`K`/`J`/`A`/`B`/`C`/`D`/`G`/`d`
                    // without `?`, `!`, `$`, `"`, `'`, or `s` final byte).
                    if idx + 2 < bytes.len() && bytes[idx + 1] == b'[' {
                        let start = idx + 2;
                        let mut p = start;
                        let mut has_ext_marker = false;
                        while p < bytes.len() {
                            let c = bytes[p];
                            if (0x20..=0x3f).contains(&c) {
                                if matches!(c, b'?' | b'!' | b'$' | b'"' | b'\'') {
                                    has_ext_marker = true;
                                }
                                p += 1;
                            } else {
                                break;
                            }
                        }
                        if p < bytes.len() && (0x40..=0x7e).contains(&bytes[p]) {
                            let final_byte = bytes[p];
                            if !has_ext_marker && final_byte != b's' {
                                idx = p + 1;
                                continue;
                            }
                        }
                    }
                }
                ExtScanState::Csi if self.csi_overflow => {
                    while idx < bytes.len() && (0x20..=0x3f).contains(&bytes[idx]) {
                        idx += 1;
                    }
                    if idx >= bytes.len() {
                        break;
                    }
                }
                ExtScanState::Osc => {
                    let rem = &bytes[idx..];
                    let stop = match memchr::memchr3(0x07, 0x1b, 0x18, rem) {
                        Some(p) => memchr::memchr(0x1a, &rem[..p]).unwrap_or(p),
                        None => memchr::memchr(0x1a, rem).unwrap_or(rem.len()),
                    };
                    idx += stop;
                    if idx >= bytes.len() {
                        break;
                    }
                }
                ExtScanState::SosPmApc => {
                    let rem = &bytes[idx..];
                    let stop = memchr::memchr3(0x1b, 0x18, 0x1a, rem).unwrap_or(rem.len());
                    idx += stop;
                    if idx >= bytes.len() {
                        break;
                    }
                }
                ExtScanState::Dcs if self.dcs_overflow => {
                    let rem = &bytes[idx..];
                    let stop = memchr::memchr3(0x1b, 0x18, 0x1a, rem).unwrap_or(rem.len());
                    idx += stop;
                    if idx >= bytes.len() {
                        break;
                    }
                }
                _ => {}
            }

            let was_non_ground = self.state != ExtScanState::Ground;
            let b = bytes[idx];
            let event = self.feed_byte(b);
            let end_inclusive = idx + 1;

            if let Some(event) = event {
                if matches!(event, InlineExtEvent::Decslrm(_, _)) && ctx.grapheme.declrmm() {
                    // When `DECLRMM` (`?69`) is active, `CSI Pl ; Pr s` sets left/right margins
                    // rather than saving cursor (`SCOSC`). Feed everything up to the final `'s'`
                    // normally, then suppress `save_cursor_position` on the final byte so `ESC 7`
                    // saved cursor state is preserved across `DECSLRM`.
                    if segment_start < idx {
                        let mut handler = FjordTermHandler::with_context(
                            term,
                            ctx.grapheme,
                            ctx.dynamic_colors,
                            ctx.modify_other_keys,
                            ctx.resize_gen,
                        );
                        parser.advance(&mut handler, &bytes[segment_start..idx]);
                    }
                    ctx.grapheme.set_suppress_next_save_cursor(true);
                    {
                        let mut handler = FjordTermHandler::with_context(
                            term,
                            ctx.grapheme,
                            ctx.dynamic_colors,
                            ctx.modify_other_keys,
                            ctx.resize_gen,
                        );
                        parser.advance(&mut handler, &bytes[idx..end_inclusive]);
                    }
                    ctx.grapheme.set_suppress_next_save_cursor(false);
                    self.vte_ground_clean =
                        self.is_ground() && std::str::from_utf8(&bytes[segment_start..end_inclusive]).is_ok();
                } else {
                    self.advance_segment_resumable(
                        parser,
                        term,
                        &mut ctx,
                        &bytes[segment_start..end_inclusive],
                        seg_starts_ground,
                        self.is_ground(),
                    );
                }
                match event {
                    InlineExtEvent::SoftReset => {
                        apply_soft_reset(term, ctx.grapheme, ctx.modify_other_keys);
                    }
                    InlineExtEvent::Decrqss(query) => {
                        let reply =
                            format_decrqss_reply(term, ctx.grapheme, ctx.resize_gen, &query);
                        emit_reply(reply);
                    }
                    InlineExtEvent::RectOp { kind, params } => {
                        apply_rect_op(term, ctx.grapheme, ctx.resize_gen, kind, &params);
                    }
                    InlineExtEvent::Decsca(mode) => {
                        ctx.grapheme.set_decsca_protected(mode == Some(1));
                    }
                    InlineExtEvent::SelectiveEraseLine(mode) => {
                        apply_selective_erase_line(term, ctx.grapheme, mode);
                    }
                    InlineExtEvent::SelectiveEraseDisplay(mode) => {
                        apply_selective_erase_display(term, ctx.grapheme, mode);
                    }
                    InlineExtEvent::Decslrm(left, right) => {
                        apply_decslrm(term, ctx.grapheme, ctx.resize_gen, left, right);
                    }
                    InlineExtEvent::InsertCols(count) => {
                        apply_insert_delete_cols(term, ctx.grapheme, ctx.resize_gen, count, true);
                    }
                    InlineExtEvent::DeleteCols(count) => {
                        apply_insert_delete_cols(term, ctx.grapheme, ctx.resize_gen, count, false);
                    }
                    InlineExtEvent::LineAttr(attr) => {
                        ctx.grapheme.break_cluster();
                        let line = term.grid().cursor.point.line.0;
                        ctx.grapheme.set_line_attr(line, attr);
                    }
                }
                segment_start = end_inclusive;
                seg_starts_ground = self.is_ground();
            } else if was_non_ground && !seg_starts_ground && self.is_ground() {
                // A split control sequence from the previous chunk just completed and returned to
                // `Ground`: flush only this tiny prefix to `vte` so the remainder of the chunk can
                // immediately re-enter the Ground-state bulk fast path!
                let prefix = &bytes[segment_start..end_inclusive];
                let mut handler = FjordTermHandler::with_context(
                    term,
                    ctx.grapheme,
                    ctx.dynamic_colors,
                    ctx.modify_other_keys,
                    ctx.resize_gen,
                );
                parser.advance(&mut handler, prefix);
                self.vte_ground_clean = std::str::from_utf8(prefix).is_ok();
                segment_start = end_inclusive;
                seg_starts_ground = true;
            }

            idx = end_inclusive;
        }

        if segment_start < bytes.len() {
            let ends_ground = ctx.vte_ends_ground && self.is_ground();
            self.advance_segment_resumable(
                parser,
                term,
                &mut ctx,
                &bytes[segment_start..],
                seg_starts_ground,
                ends_ground,
            );
        }
    }
}

fn parse_csi_numeric_params(bytes: &[u8]) -> Option<Vec<Option<usize>>> {
    if !bytes.iter().all(|&b| b.is_ascii_digit() || b == b';') {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(8);
    for part in bytes.split(|&b| b == b';').take(16) {
        if part.is_empty() {
            out.push(None);
        } else {
            let mut val = 0usize;
            for &d in part {
                val = val.saturating_mul(10).saturating_add(usize::from(d - b'0'));
            }
            out.push(Some(val));
        }
    }
    Some(out)
}

fn rect_bounds<T: EventListener>(
    term: &Term<T>,
    grapheme: &GraphemeState,
    resize_gen: u64,
) -> Option<(usize, usize, usize, usize)> {
    let lines = term.screen_lines();
    let cols = term.columns();
    if lines == 0 || cols == 0 {
        return None;
    }
    if term.mode().contains(TermMode::ORIGIN) {
        let (top, bottom) = grapheme.effective_scroll_region(lines, resize_gen);
        let (left, right) = grapheme.effective_lr_margins(cols, resize_gen);
        Some((top - 1, bottom - 1, left - 1, right - 1))
    } else {
        Some((0, lines - 1, 0, cols - 1))
    }
}

fn resolve_rect<T: EventListener>(
    term: &Term<T>,
    grapheme: &GraphemeState,
    resize_gen: u64,
    pt: Option<usize>,
    pl: Option<usize>,
    pb: Option<usize>,
    pr: Option<usize>,
) -> Option<(usize, usize, usize, usize)> {
    let (min_row, max_row, min_col, max_col) = rect_bounds(term, grapheme, resize_gen)?;
    let top_1 = pt.filter(|&v| v > 0).unwrap_or(1);
    let left_1 = pl.filter(|&v| v > 0).unwrap_or(1);
    let bottom_1 = pb.filter(|&v| v > 0);
    let right_1 = pr.filter(|&v| v > 0);

    if let Some(b) = bottom_1
        && top_1 > b
    {
        return None;
    }
    if let Some(r) = right_1
        && left_1 > r
    {
        return None;
    }

    let top = (min_row + top_1 - 1).min(max_row);
    let bottom = match bottom_1 {
        Some(b) => (min_row + b - 1).min(max_row),
        None => max_row,
    };
    let left = (min_col + left_1 - 1).min(max_col);
    let right = match right_1 {
        Some(r) => (min_col + r - 1).min(max_col),
        None => max_col,
    };
    if top > bottom || left > right {
        return None;
    }
    Some((top, left, bottom, right))
}

fn clean_split_wide_edges<T: EventListener>(
    term: &mut Term<T>,
    row_idx: usize,
    left: usize,
    right: usize,
    cols: usize,
    bg: AnsiColor,
) {
    let grid = term.grid_mut();
    let row = &mut grid[Line(row_idx as i32)];
    if left > 0 && row[Column(left)].flags.contains(Flags::WIDE_CHAR_SPACER) {
        row[Column(left - 1)] = Cell {
            bg,
            ..Cell::default()
        };
    }
    if right + 1 < cols && row[Column(right)].flags.contains(Flags::WIDE_CHAR) {
        row[Column(right + 1)] = Cell {
            bg,
            ..Cell::default()
        };
    }
}

/// Execute VT420 rectangular area operations (`DECFRA`, `DECERA`, `DECSERA`, `DECCRA`,
/// `DECCARA`, `DECRARA`) without moving the cursor.
fn apply_rect_op<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    resize_gen: u64,
    kind: RectOpKind,
    params: &[Option<usize>],
) {
    grapheme.break_cluster();
    let get = |idx: usize| -> Option<usize> { params.get(idx).copied().flatten() };

    match kind {
        RectOpKind::Fill => {
            // DECFRA (`CSI Pc ; Pt ; Pl ; Pb ; Pr $ x`): Pc must be printable (32..=126 or 160..=255).
            let Some(pc) = get(0) else {
                return;
            };
            if !(32..=126).contains(&pc) && !(160..=255).contains(&pc) {
                return;
            }
            let Some(fill_char) = char::from_u32(pc as u32) else {
                return;
            };
            let Some((top, left, bottom, right)) =
                resolve_rect(term, grapheme, resize_gen, get(1), get(2), get(3), get(4))
            else {
                return;
            };
            let cols = term.columns();
            let mut template = term.grid().cursor.template.clone();
            template.c = fill_char;
            template
                .flags
                .remove(Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE);
            let bg = template.bg;
            let prot = grapheme.decsca_protected();
            for r in top..=bottom {
                clean_split_wide_edges(term, r, left, right, cols, bg);
                let row = &mut term.grid_mut()[Line(r as i32)];
                for c in left..=right {
                    row[Column(c)] = template.clone();
                    grapheme.mark_cell_protection(r as i32, c, prot);
                }
            }
            term.selection = None;
        }
        RectOpKind::Erase => {
            // DECERA (`CSI Pt ; Pl ; Pb ; Pr $ z`)
            let Some((top, left, bottom, right)) =
                resolve_rect(term, grapheme, resize_gen, get(0), get(1), get(2), get(3))
            else {
                return;
            };
            let cols = term.columns();
            let bg = term.grid().cursor.template.bg;
            for r in top..=bottom {
                clean_split_wide_edges(term, r, left, right, cols, bg);
                let row = &mut term.grid_mut()[Line(r as i32)];
                for c in left..=right {
                    row[Column(c)] = Cell {
                        bg,
                        ..Cell::default()
                    };
                    grapheme.mark_cell_protection(r as i32, c, false);
                }
            }
            term.selection = None;
        }
        RectOpKind::SelectiveErase => {
            // DECSERA (`CSI Pt ; Pl ; Pb ; Pr $ {`): erase unprotected characters (including
            // any attached zero-width combining codepoints) while preserving SGR attributes.
            let Some((top, left, bottom, right)) =
                resolve_rect(term, grapheme, resize_gen, get(0), get(1), get(2), get(3))
            else {
                return;
            };
            let cols = term.columns();
            let bg = term.grid().cursor.template.bg;
            for r in top..=bottom {
                clean_split_wide_edges(term, r, left, right, cols, bg);
                let row = &mut term.grid_mut()[Line(r as i32)];
                for c in left..=right {
                    if grapheme.is_cell_protected(r as i32, c) {
                        continue;
                    }
                    let prev = &row[Column(c)];
                    let mut flags = prev.flags;
                    flags.remove(
                        Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER,
                    );
                    let mut erased = Cell {
                        c: ' ',
                        fg: prev.fg,
                        bg: prev.bg,
                        flags,
                        ..Cell::default()
                    };
                    erased.set_underline_color(prev.underline_color());
                    erased.set_hyperlink(prev.hyperlink());
                    row[Column(c)] = erased;
                }
            }
            term.selection = None;
        }
        RectOpKind::Copy => {
            // DECCRA (`CSI Pts ; Pls ; Pbs ; Prs ; Pps ; Ptd ; Pld ; Ppd $ v`)
            let src_page = get(4).filter(|&v| v > 0).unwrap_or(1);
            let dst_page = get(7).filter(|&v| v > 0).unwrap_or(1);
            if src_page != 1 || dst_page != 1 {
                return;
            }
            let Some((src_top, src_left, src_bottom, src_right)) =
                resolve_rect(term, grapheme, resize_gen, get(0), get(1), get(2), get(3))
            else {
                return;
            };
            let Some((min_row, max_row, min_col, max_col)) =
                rect_bounds(term, grapheme, resize_gen)
            else {
                return;
            };
            let cols = term.columns();
            let dst_top_1 = get(5).filter(|&v| v > 0).unwrap_or(1);
            let dst_left_1 = get(6).filter(|&v| v > 0).unwrap_or(1);
            let dst_top = min_row + dst_top_1 - 1;
            let dst_left = min_col + dst_left_1 - 1;
            if dst_top > max_row || dst_left > max_col {
                return;
            }

            let height = (src_bottom - src_top + 1).min(max_row - dst_top + 1);
            let width = (src_right - src_left + 1).min(max_col - dst_left + 1);
            if height == 0 || width == 0 {
                return;
            }

            // Snapshot source rectangle (including DECSCA protection bits) so overlapping copies
            // are exact, and sanitize half-wide cells cut by the left/right edges of the slice.
            let mut snapshot = Vec::with_capacity(height * width);
            {
                let grid = term.grid();
                for dr in 0..height {
                    let src_r = src_top + dr;
                    let row = &grid[Line(src_r as i32)];
                    for dc in 0..width {
                        let src_c = src_left + dc;
                        let mut cell = row[Column(src_c)].clone();
                        cell.flags.remove(Flags::WRAPLINE);
                        if (dc == 0 && cell.flags.contains(Flags::WIDE_CHAR_SPACER))
                            || (dc + 1 == width && cell.flags.contains(Flags::WIDE_CHAR))
                        {
                            cell = Cell {
                                bg: cell.bg,
                                ..Cell::default()
                            };
                        }
                        let prot = grapheme.is_cell_protected(src_r as i32, src_c);
                        snapshot.push((cell, prot));
                    }
                }
            }

            let bg = term.grid().cursor.template.bg;
            for dr in 0..height {
                let target_row = dst_top + dr;
                clean_split_wide_edges(term, target_row, dst_left, dst_left + width - 1, cols, bg);
                let row = &mut term.grid_mut()[Line(target_row as i32)];
                for dc in 0..width {
                    let (ref cell, prot) = snapshot[dr * width + dc];
                    row[Column(dst_left + dc)] = cell.clone();
                    grapheme.mark_cell_protection(target_row as i32, dst_left + dc, prot);
                }
            }
            term.selection = None;
        }
        RectOpKind::ChangeAttrs | RectOpKind::ReverseAttrs => {
            // DECCARA (`$ r`) / DECRARA (`$ t`): `CSI Pt ; Pl ; Pb ; Pr ; Ps1 ; Ps2 ...`
            let Some((top, left, bottom, right)) =
                resolve_rect(term, grapheme, resize_gen, get(0), get(1), get(2), get(3))
            else {
                return;
            };
            let sgr_params = if params.len() > 4 { &params[4..] } else { &[Some(0)] };
            let reverse = kind == RectOpKind::ReverseAttrs;
            let grid = term.grid_mut();
            for r in top..=bottom {
                let row = &mut grid[Line(r as i32)];
                for c in left..=right {
                    let flags = &mut row[Column(c)].flags;
                    for &p in sgr_params {
                        let code = p.unwrap_or(0);
                        if reverse {
                            match code {
                                0 => *flags ^= Flags::BOLD | Flags::UNDERLINE | Flags::INVERSE,
                                1 => flags.toggle(Flags::BOLD),
                                4 => flags.toggle(Flags::UNDERLINE),
                                7 => flags.toggle(Flags::INVERSE),
                                _ => {}
                            }
                        } else {
                            match code {
                                0 => flags.remove(Flags::BOLD | Flags::ALL_UNDERLINES | Flags::INVERSE),
                                1 => flags.insert(Flags::BOLD),
                                4 => {
                                    flags.remove(Flags::ALL_UNDERLINES);
                                    flags.insert(Flags::UNDERLINE);
                                }
                                7 => flags.insert(Flags::INVERSE),
                                22 => flags.remove(Flags::BOLD | Flags::DIM),
                                24 => flags.remove(Flags::ALL_UNDERLINES),
                                27 => flags.remove(Flags::INVERSE),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

fn selective_erase_range<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &GraphemeState,
    row_idx: usize,
    start_col: usize,
    end_col_excl: usize,
    bg: AnsiColor,
) {
    if start_col >= end_col_excl {
        return;
    }
    let cols = term.columns();
    let r_i32 = row_idx as i32;
    let row = &mut term.grid_mut()[Line(r_i32)];
    // Clean split wide-character neighbors if the erased boundary cuts a wide glyph in half.
    if start_col > 0
        && !grapheme.is_cell_protected(r_i32, start_col)
        && !grapheme.is_cell_protected(r_i32, start_col - 1)
        && row[Column(start_col)].flags.contains(Flags::WIDE_CHAR_SPACER)
    {
        row[Column(start_col - 1)] = Cell {
            bg,
            ..Cell::default()
        };
    }
    if end_col_excl < cols
        && !grapheme.is_cell_protected(r_i32, end_col_excl - 1)
        && !grapheme.is_cell_protected(r_i32, end_col_excl)
        && row[Column(end_col_excl - 1)].flags.contains(Flags::WIDE_CHAR)
    {
        row[Column(end_col_excl)] = Cell {
            bg,
            ..Cell::default()
        };
    }
    for c in start_col..end_col_excl {
        if grapheme.is_cell_protected(r_i32, c) {
            continue;
        }
        row[Column(c)] = Cell {
            bg,
            ..Cell::default()
        };
    }
}

/// `DECSEL` (`CSI ? 0/1/2 K`) — Selective Erase in Line (leaves `DECSCA`-protected cells intact).
fn apply_selective_erase_line<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    mode: usize,
) {
    grapheme.break_cluster();
    let cols = term.columns();
    if cols == 0 {
        return;
    }
    let pt = term.grid().cursor.point;
    if pt.line.0 < 0 || (pt.line.0 as usize) >= term.screen_lines() {
        return;
    }
    let row = pt.line.0 as usize;
    let col = pt.column.0.min(cols - 1);
    let bg = term.grid().cursor.template.bg;
    match mode {
        0 => selective_erase_range(term, grapheme, row, col, cols, bg),
        1 => selective_erase_range(term, grapheme, row, 0, col + 1, bg),
        2 => selective_erase_range(term, grapheme, row, 0, cols, bg),
        _ => return,
    }
    term.selection = None;
}

/// `DECSED` (`CSI ? 0/1/2 J`) — Selective Erase in Display (leaves `DECSCA`-protected cells intact).
fn apply_selective_erase_display<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    mode: usize,
) {
    grapheme.break_cluster();
    let cols = term.columns();
    let lines = term.screen_lines();
    if cols == 0 || lines == 0 {
        return;
    }
    let pt = term.grid().cursor.point;
    let cur_row = pt.line.0.clamp(0, (lines - 1) as i32) as usize;
    let cur_col = pt.column.0.min(cols - 1);
    let bg = term.grid().cursor.template.bg;
    match mode {
        0 => {
            selective_erase_range(term, grapheme, cur_row, cur_col, cols, bg);
            for r in (cur_row + 1)..lines {
                selective_erase_range(term, grapheme, r, 0, cols, bg);
            }
        }
        1 => {
            for r in 0..cur_row {
                selective_erase_range(term, grapheme, r, 0, cols, bg);
            }
            selective_erase_range(term, grapheme, cur_row, 0, cur_col + 1, bg);
        }
        2 => {
            for r in 0..lines {
                selective_erase_range(term, grapheme, r, 0, cols, bg);
            }
        }
        _ => return,
    }
    term.selection = None;
}

/// `DECSLRM` (`CSI Pl ; Pr s`) — Set Left and Right Margins when `DECLRMM` (`CSI ? 69 h`) is enabled.
fn apply_decslrm<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    resize_gen: u64,
    left_opt: Option<usize>,
    right_opt: Option<usize>,
) {
    if !grapheme.declrmm() {
        return;
    }
    grapheme.break_cluster();
    let cols = term.columns();
    if cols < 2 {
        return;
    }
    let left = left_opt.filter(|&v| v > 0).unwrap_or(1).clamp(1, cols);
    let right = right_opt.filter(|&v| v > 0).unwrap_or(cols).clamp(1, cols);
    if left >= right {
        return;
    }
    grapheme.set_lr_margins(Some((left, right)), resize_gen);
    let (target_line, target_col) = if term.mode().contains(TermMode::ORIGIN) {
        let (top, _) = grapheme.effective_scroll_region(term.screen_lines(), resize_gen);
        ((top - 1) as i32, left - 1)
    } else {
        (0, 0)
    };
    term.goto(target_line, target_col);
}

/// `DECIC` (`CSI Pn ' }`) and `DECDC` (`CSI Pn ' ~`) — Insert/Delete Columns inside active margins.
fn apply_insert_delete_cols<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    resize_gen: u64,
    count: usize,
    insert: bool,
) {
    grapheme.break_cluster();
    let cols = term.columns();
    let lines = term.screen_lines();
    if cols == 0 || lines == 0 {
        return;
    }
    let (top, bottom) = grapheme.effective_scroll_region(lines, resize_gen);
    let (left, right) = grapheme.effective_lr_margins(cols, resize_gen);
    let top_idx = top - 1;
    let bottom_idx = bottom - 1;
    let left_idx = left - 1;
    let right_idx = right - 1;

    let pt = term.grid().cursor.point;
    if pt.line.0 < 0 {
        return;
    }
    let cur_row = pt.line.0 as usize;
    let cur_col = pt.column.0;
    if cur_row < top_idx || cur_row > bottom_idx || cur_col < left_idx || cur_col > right_idx {
        return;
    }

    let span = right_idx - cur_col + 1;
    let shift = count.min(span);
    let bg = term.grid().cursor.template.bg;

    for r in top_idx..=bottom_idx {
        clean_split_wide_edges(term, r, cur_col, right_idx, cols, bg);
        let r_i32 = r as i32;
        if insert {
            let row = &mut term.grid_mut()[Line(r_i32)];
            for c in ((cur_col + shift)..=right_idx).rev() {
                let mut moved = row[Column(c - shift)].clone();
                moved.flags.remove(Flags::WRAPLINE);
                row[Column(c)] = moved;
                let prot = grapheme.is_cell_protected(r_i32, c - shift);
                grapheme.mark_cell_protection(r_i32, c, prot);
            }
            // If a wide character was pushed onto the right margin edge without its spacer,
            // replace the truncated half-wide cell with a blank.
            if row[Column(right_idx)].flags.contains(Flags::WIDE_CHAR) {
                row[Column(right_idx)] = Cell {
                    bg,
                    ..Cell::default()
                };
                grapheme.mark_cell_protection(r_i32, right_idx, false);
            }
            for c in cur_col..(cur_col + shift) {
                row[Column(c)] = Cell {
                    bg,
                    ..Cell::default()
                };
                grapheme.mark_cell_protection(r_i32, c, false);
            }
        } else {
            let row = &mut term.grid_mut()[Line(r_i32)];
            for c in cur_col..=(right_idx - shift) {
                let mut moved = row[Column(c + shift)].clone();
                moved.flags.remove(Flags::WRAPLINE);
                row[Column(c)] = moved;
                let prot = grapheme.is_cell_protected(r_i32, c + shift);
                grapheme.mark_cell_protection(r_i32, c, prot);
            }
            // If `cur_col + shift` cut through the right half of a wide character, clear the
            // orphaned `WIDE_CHAR_SPACER` that landed at `cur_col`.
            if row[Column(cur_col)].flags.contains(Flags::WIDE_CHAR_SPACER) {
                row[Column(cur_col)] = Cell {
                    bg,
                    ..Cell::default()
                };
                grapheme.mark_cell_protection(r_i32, cur_col, false);
            }
            for c in (right_idx + 1 - shift)..=right_idx {
                row[Column(c)] = Cell {
                    bg,
                    ..Cell::default()
                };
                grapheme.mark_cell_protection(r_i32, c, false);
            }
        }
    }
    term.selection = None;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use alacritty_terminal::grid::Dimensions;
    use alacritty_terminal::index::{Column, Line, Point};
    use alacritty_terminal::term::{Config as TermConfig, Term, TermMode};
    use alacritty_terminal::vte::ansi::{Color as AnsiColor, CursorShape, NamedColor, Processor};
    use fjord_ssh::SessionSize;
    use parking_lot::Mutex;

    use super::*;
    use crate::input::{KeyModifiers, encode_key};
    use crate::palette::TerminalPalette;
    use crate::protocol::ProtocolInterceptor;
    use crate::session_extras::AnsiPlainTextFilter;
    use crate::{EventProxy, OscLengthGuard, TerminalEvent};

    struct TestDims {
        cols: usize,
        rows: usize,
    }

    impl Dimensions for TestDims {
        fn total_lines(&self) -> usize {
            self.rows
        }
        fn screen_lines(&self) -> usize {
            self.rows
        }
        fn columns(&self) -> usize {
            self.cols
        }
    }

    /// Full integrated terminal pipeline harness exercising `ProtocolInterceptor`, `OscLengthGuard`,
    /// `EventProxy`, `alacritty_terminal::Term`, `GraphemeState`, and `InlineExtState`.
    struct ConformanceHarness {
        term: Term<EventProxy>,
        parser: Processor,
        grapheme: GraphemeState,
        ext: InlineExtState,
        interceptor: ProtocolInterceptor,
        osc_guard: OscLengthGuard,
        osc_scratch: Vec<u8>,
        pending_replies: Arc<Mutex<Vec<Vec<u8>>>>,
        dynamic_colors: Arc<Mutex<Colors>>,
        modify_other_keys: Arc<AtomicU8>,
        palette: Arc<Mutex<TerminalPalette>>,
        resize_gen: Arc<AtomicU64>,
    }

    impl ConformanceHarness {
        fn new(cols: usize, rows: usize) -> Self {
            let pending_replies = Arc::new(Mutex::new(Vec::new()));
            let palette = Arc::new(Mutex::new(TerminalPalette::slate_dark()));
            let dynamic_colors = Arc::new(Mutex::new(Colors::default()));
            let modify_other_keys = Arc::new(AtomicU8::new(0));
            let size = Arc::new(Mutex::new(SessionSize::with_pixels(
                cols as u16,
                rows as u16,
                (cols * 8) as u16,
                (rows * 16) as u16,
            )));
            let on_event: Arc<dyn Fn(TerminalEvent) + Send + Sync> = Arc::new(|_| {});
            let proxy = EventProxy {
                on_event,
                pending_replies: Arc::clone(&pending_replies),
                palette: Arc::clone(&palette),
                dynamic_colors: Arc::clone(&dynamic_colors),
                size: Arc::clone(&size),
            };
            let term = Term::new(
                TermConfig {
                    scrolling_history: 100,
                    kitty_keyboard: true,
                    ..TermConfig::default()
                },
                &TestDims { cols, rows },
                proxy,
            );
            let interceptor = ProtocolInterceptor::new(
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&modify_other_keys),
                size,
            );
            Self {
                term,
                parser: Processor::new(),
                grapheme: GraphemeState::new(),
                ext: InlineExtState::new(),
                interceptor,
                osc_guard: OscLengthGuard::default(),
                osc_scratch: Vec::new(),
                pending_replies,
                dynamic_colors,
                modify_other_keys,
                palette,
                resize_gen: Arc::new(AtomicU64::new(0)),
            }
        }

        fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
            let vte_starts_ground = self.interceptor.is_ground() && !self.osc_guard.is_active();
            let scan = self.interceptor.scan(bytes);
            let mut all_replies = scan.replies;
            let safe = if self.osc_guard.is_active() || scan.has_osc || scan.has_apc || scan.has_dcs {
                self.osc_guard.filter(bytes, &mut self.osc_scratch)
            } else {
                bytes
            };
            let vte_ends_ground = self.interceptor.is_ground() && !self.osc_guard.is_active();
            let rgen = self.resize_gen.load(Ordering::Acquire);
            let pending = Arc::clone(&self.pending_replies);
            let mut emit = |reply: Vec<u8>| {
                pending.lock().push(reply);
            };
            self.ext.advance_term(
                &mut self.parser,
                &mut self.term,
                AdvanceContext {
                    grapheme: &mut self.grapheme,
                    dynamic_colors: Some(self.dynamic_colors.as_ref()),
                    modify_other_keys: Some(self.modify_other_keys.as_ref()),
                    resize_gen: rgen,
                    vte_starts_ground,
                    vte_ends_ground,
                },
                scan.has_inline_ext,
                safe,
                &mut emit,
            );
            all_replies.extend(std::mem::take(&mut *self.pending_replies.lock()));
            all_replies
        }

        fn resize(&mut self, cols: usize, rows: usize) {
            self.term.resize(TestDims { cols, rows });
            self.resize_gen.fetch_add(1, Ordering::Release);
        }

        fn row_text(&self, line: i32) -> String {
            let cols = self.term.columns();
            let row = &self.term.grid()[Line(line)];
            let mut out = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                out.push(cell.c);
                if let Some(zw) = cell.zerowidth() {
                    for &c in zw {
                        out.push(c);
                    }
                }
            }
            out.trim_end().to_string()
        }

        fn cursor(&self) -> Point {
            self.term.grid().cursor.point
        }
    }

    #[test]
    fn decstr_soft_reset_resets_modes_margins_sgr_saved_cursor_and_preserves_screen() {
        let mut h = ConformanceHarness::new(20, 8);

        // Put text on screen and scroll one line into history.
        h.feed(b"LINE0\r\nLINE1\r\nLINE2\r\nLINE3\r\nLINE4\r\nLINE5\r\nLINE6\r\nLINE7\r\nLINE8");
        assert_eq!(h.term.history_size(), 1);

        // Mutate modes, scroll margins, SGR, charset (DEC line drawing), saved cursor, cursor style, Mode 2027.
        h.feed(
            b"\x1b[2;6r\x1b[?6h\x1b[?7l\x1b[?25l\x1b[?1h\x1b[4h\x1b[20h\x1b=\x1b[?2027h\x1b[5 q\x1b(0\x1b[1;3;31m",
        );
        // Move cursor to (row 2 inside origin = Line(2), col 4) and save cursor.
        h.feed(b"\x1b[2;5H\x1b7");
        let cursor_before_reset = h.cursor();
        assert!(h.term.mode().contains(TermMode::ORIGIN));
        assert!(!h.term.mode().contains(TermMode::LINE_WRAP));
        assert!(!h.term.mode().contains(TermMode::SHOW_CURSOR));
        assert!(h.term.mode().contains(TermMode::APP_CURSOR));
        assert!(h.term.mode().contains(TermMode::APP_KEYPAD));
        assert!(h.term.mode().contains(TermMode::INSERT));
        assert!(h.term.mode().contains(TermMode::LINE_FEED_NEW_LINE));
        assert!(h.grapheme.mode_2027());
        assert_eq!(h.term.cursor_style().shape, CursorShape::Beam);

        // Execute DECSTR (`CSI ! p`) split across chunks AND verify mid-chunk DECRQM immediately sees reset.
        let r1 = h.feed(b"\x1b[!");
        assert!(r1.is_empty());
        let r2 = h.feed(b"p\x1b[?25$p\x1b[?2027$p\x1bP$qm\x1b\\\x1bP$qr\x1b\\\x1bP$q q\x1b\\");

        // Screen content, scrollback, and live cursor position must all be preserved.
        assert_eq!(h.term.history_size(), 1);
        assert_eq!(h.row_text(0), "LINE1");
        assert_eq!(h.cursor(), cursor_before_reset);

        // Modes must be reset.
        assert!(h.term.mode().contains(TermMode::SHOW_CURSOR));
        assert!(h.term.mode().contains(TermMode::LINE_WRAP));
        assert!(!h.term.mode().contains(TermMode::ORIGIN));
        assert!(!h.term.mode().contains(TermMode::APP_CURSOR));
        assert!(!h.term.mode().contains(TermMode::APP_KEYPAD));
        assert!(!h.term.mode().contains(TermMode::INSERT));
        assert!(!h.term.mode().contains(TermMode::LINE_FEED_NEW_LINE));
        assert!(!h.grapheme.mode_2027());
        assert_eq!(h.term.cursor_style().shape, CursorShape::Block);

        // Replies reflect reset state (`?2027;2$y`, `?25;1$y`, SGR `0m`, margins `1;8r`, cursor `2 q`).
        assert!(r2.contains(&b"\x1b[?2027;2$y".to_vec()));
        assert!(r2.contains(&b"\x1b[?25;1$y".to_vec()));
        assert!(r2.contains(&b"\x1bP1$r0m\x1b\\".to_vec()));
        assert!(r2.contains(&b"\x1bP1$r1;8r\x1b\\".to_vec()));
        assert!(r2.contains(&b"\x1bP1$r2 q\x1b\\".to_vec()));

        // Character set reset: `'q'` writes ASCII `'q'`, NOT DEC Special Graphics `'─'`.
        h.feed(b"\x1b[1;1Hq");
        assert_eq!(h.term.grid()[Line(0)][Column(0)].c, 'q');
        assert!(!h.term.grid()[Line(0)][Column(0)].flags.contains(Flags::BOLD));
        assert_eq!(
            h.term.grid()[Line(0)][Column(0)].fg,
            AnsiColor::Named(NamedColor::Foreground)
        );

        // Saved cursor (`DECSC`) was reset to `(0, 0)`: restoring (`ESC 8`) moves cursor to `(0, 0)`.
        h.feed(b"\x1b[4;7H\x1b8");
        assert_eq!(h.cursor(), Point::new(Line(0), Column(0)));
    }

    #[test]
    fn decrqss_reports_sgr_margins_cursor_style_decsca_decscl_and_unknown_in_exact_order() {
        let mut h = ConformanceHarness::new(40, 24);

        // Mid-chunk ordering: SGR set -> DECRQSS m -> DECSTR -> DECRQSS m.
        let r = h.feed(
            b"\x1b[1;3;4:3;38;2;10;20;30;48;5;200;58;2;255;0;128m\x1bP$qm\x1b\\\x1b[!p\x1bP$qm\x1b\\",
        );
        assert_eq!(
            r,
            vec![
                b"\x1bP1$r0;1;3;4:3;38;2;10;20;30;48;5;200;58;2;255;0;128m\x1b\\".to_vec(),
                b"\x1bP1$r0m\x1b\\".to_vec(),
            ]
        );

        // DECSTBM valid margins, invalid margins ignored, resize resets margins (even 24 -> 30 -> 24).
        let r_margin = h.feed(b"\x1b[3;12r\x1b[15;4r\x1bP$qr\x1b\\");
        assert_eq!(r_margin, vec![b"\x1bP1$r3;12r\x1b\\".to_vec()]);
        h.resize(40, 30);
        h.resize(40, 24);
        assert_eq!(h.feed(b"\x1bP$qr\x1b\\"), vec![b"\x1bP1$r1;24r\x1b\\".to_vec()]);

        // DECSCUSR cursor styles 1..=6.
        assert_eq!(
            h.feed(b"\x1b[1 q\x1bP$q q\x1b\\\x1b[4 q\x1bP$q q\x1b\\\x1b[6 q\x1bP$q q\x1b\\"),
            vec![
                b"\x1bP1$r1 q\x1b\\".to_vec(),
                b"\x1bP1$r4 q\x1b\\".to_vec(),
                b"\x1bP1$r6 q\x1b\\".to_vec(),
            ]
        );

        // DECSCA, DECSCL, unknown selector, and split-chunk DECRQSS.
        assert_eq!(
            h.feed(b"\x1bP$q\"q\x1b\\\x1bP$q\"p\x1b\\\x1bP$qxyz\x1b\\"),
            vec![
                b"\x1bP1$r0\"q\x1b\\".to_vec(),
                b"\x1bP1$r62;1\"p\x1b\\".to_vec(),
                b"\x1bP0$r\x1b\\".to_vec(),
            ]
        );
        assert!(h.feed(b"\x1b[32m\x1bP$q").is_empty());
        assert_eq!(
            h.feed(b"m\x1b\\"),
            vec![b"\x1bP1$r0;32m\x1b\\".to_vec()]
        );
    }

    #[test]
    fn decrqm_and_device_identification_conform_without_duplicate_replies() {
        let mut h = ConformanceHarness::new(80, 24);

        // Standard DEC private modes + ANSI modes.
        let r1 = h.feed(
            b"\x1b[?1h\x1b[?1$p\x1b[?7$p\x1b[?25$p\x1b[?1000h\x1b[?1000$p\x1b[?2004h\x1b[?2004$p\x1b[4h\x1b[4$p\x1b[20$p",
        );
        assert_eq!(
            r1,
            vec![
                b"\x1b[?1;1$y".to_vec(),
                b"\x1b[?7;1$y".to_vec(),
                b"\x1b[?25;1$y".to_vec(),
                b"\x1b[?1000;1$y".to_vec(),
                b"\x1b[?2004;1$y".to_vec(),
                b"\x1b[4;1$y".to_vec(),
                b"\x1b[20;2$y".to_vec(),
            ]
        );

        // Extended modes 2026/2027/2031/2048 emit exactly one authoritative reply each (no `;0$y`).
        let r2 = h.feed(b"\x1b[?2027h\x1b[?2027$p\x1b[?2031$p\x1b[?2048$p");
        assert_eq!(
            r2,
            vec![
                b"\x1b[?2027;1$y".to_vec(),
                b"\x1b[?2031;2$y".to_vec(),
                b"\x1b[?2048;2$y".to_vec(),
            ]
        );

        // XTVERSION, DA1 (VT220 + Sixel + ANSI color), DA2, DSR (5n / 6n).
        let r3 = h.feed(b"\x1b[>q\x1b[c\x1b[>c\x1b[5n\x1b[3;7H\x1b[6n");
        let expected_xtv = format!("\x1bP>|Fjord {}\x1b\\", env!("CARGO_PKG_VERSION")).into_bytes();
        assert_eq!(r3[0], expected_xtv);
        assert_eq!(r3[1], b"\x1b[?62;4;22c".to_vec());
        assert!(r3[2].starts_with(b"\x1b[>0;") && r3[2].ends_with(b"c"));
        assert_eq!(r3[3], b"\x1b[0n".to_vec());
        assert_eq!(r3[4], b"\x1b[3;7R".to_vec());
    }

    #[test]
    fn decawm_pending_wrap_xenl_and_no_wrap_edge_cases() {
        let mut h = ConformanceHarness::new(5, 4);

        // Writing exact width sets pending-wrap on last col (4) without advancing line.
        h.feed(b"ABCDE");
        assert_eq!(h.cursor(), Point::new(Line(0), Column(4)));
        assert!(h.term.grid().cursor.input_needs_wrap);
        assert!(!h.term.grid()[Line(0)][Column(4)].flags.contains(Flags::WRAPLINE));

        // CR while pending-wrap stays on the same line (line 0, col 0) and clears pending-wrap.
        h.feed(b"\r");
        assert_eq!(h.cursor(), Point::new(Line(0), Column(0)));
        assert!(!h.term.grid().cursor.input_needs_wrap);

        // Next printable char after pending-wrap wraps to line 1 col 0 and marks WRAPLINE.
        h.feed(b"12345X");
        assert_eq!(h.row_text(0), "12345");
        assert!(h.term.grid()[Line(0)][Column(4)].flags.contains(Flags::WRAPLINE));
        assert_eq!(h.row_text(1), "X");
        assert_eq!(h.cursor(), Point::new(Line(1), Column(1)));

        // LF while pending-wrap advances exactly one line (not two).
        h.feed(b"\x1b[3;1Habcde\nZ");
        assert_eq!(h.row_text(2), "abcde");
        assert_eq!(h.term.grid()[Line(3)][Column(4)].c, 'Z');

        // Wide char at last column wraps cleanly with LEADING_WIDE_CHAR_SPACER | WRAPLINE.
        let mut w = ConformanceHarness::new(5, 3);
        w.feed("abcd中".as_bytes());
        assert!(
            w.term.grid()[Line(0)][Column(4)]
                .flags
                .contains(Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE)
        );
        assert_eq!(w.term.grid()[Line(1)][Column(0)].c, '中');
        assert!(w.term.grid()[Line(1)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(w.cursor(), Point::new(Line(1), Column(2)));

        // DECAWM off (`CSI ? 7 l`): overwrites last column instead of wrapping.
        let mut nw = ConformanceHarness::new(4, 3);
        nw.feed(b"\x1b[?7lABCDEF");
        assert_eq!(nw.row_text(0), "ABCF");
        assert_eq!(nw.row_text(1), "");
        assert_eq!(nw.cursor(), Point::new(Line(0), Column(3)));
    }

    #[test]
    fn decom_origin_mode_and_decstbm_scroll_region_operations() {
        let mut h = ConformanceHarness::new(10, 6);
        h.feed(b"R0\r\nR1\r\nR2\r\nR3\r\nR4\r\nR5");

        // Set scroll region rows 2..=5 (0-based lines 1..=4) and enable Origin Mode (`DECOM`).
        h.feed(b"\x1b[2;5r\x1b[?6h");
        assert_eq!(h.cursor(), Point::new(Line(1), Column(0)));

        // CUP clamps inside scroll region under DECOM (`1;1` -> Line(1), `99;1` -> Line(4)).
        h.feed(b"\x1b[99;1H");
        assert_eq!(h.cursor(), Point::new(Line(4), Column(0)));

        // LF at bottom margin scrolls only lines 1..=4; R0 and R5 remain untouched.
        h.feed(b"\nNEW");
        assert_eq!(h.row_text(0), "R0");
        assert_eq!(h.row_text(1), "R2");
        assert_eq!(h.row_text(2), "R3");
        assert_eq!(h.row_text(3), "R4");
        assert_eq!(h.row_text(4), "NEW");
        assert_eq!(h.row_text(5), "R5");

        // Reverse Index (`ESC M`) at top margin scrolls down inside lines 1..=4 only.
        h.feed(b"\x1b[1;1H\x1bMTOP");
        assert_eq!(h.row_text(0), "R0");
        assert_eq!(h.row_text(1), "TOP");
        assert_eq!(h.row_text(2), "R2");
        assert_eq!(h.row_text(4), "R4");
        assert_eq!(h.row_text(5), "R5");

        // IL (`CSI 1 L`) and DL (`CSI 1 M`) operate strictly inside margins.
        h.feed(b"\x1b[2;1H\x1b[1LINS");
        assert_eq!(h.row_text(1), "TOP");
        assert_eq!(h.row_text(2), "INS");
        assert_eq!(h.row_text(3), "R2");
        assert_eq!(h.row_text(5), "R5");

        h.feed(b"\x1b[2;1H\x1b[1M");
        assert_eq!(h.row_text(2), "R2");
        assert_eq!(h.row_text(5), "R5");
    }

    #[test]
    fn ecma48_ich_dch_ech_el_ed_and_ris() {
        let mut h = ConformanceHarness::new(10, 4);

        // ICH (`CSI 2 @`) inserts 2 blanks shifting right.
        h.feed(b"ABCDEF\x1b[1;3H\x1b[2@");
        assert_eq!(h.row_text(0), "AB  CDEF");

        // DCH (`CSI 2 P`) deletes 2 chars shifting left.
        h.feed(b"\x1b[1;3H\x1b[2P");
        assert_eq!(h.row_text(0), "ABCDEF");

        // ECH (`CSI 2 X`) erases in-place without shifting.
        h.feed(b"\x1b[1;3H\x1b[2X");
        assert_eq!(h.row_text(0), "AB  EF");

        // EL (`CSI 0 K` right, `CSI 1 K` left, `CSI 2 K` all).
        h.feed(b"\x1b[2;1H0123456789\x1b[2;6H\x1b[0K");
        assert_eq!(h.row_text(1), "01234");
        h.feed(b"\x1b[3;1H0123456789\x1b[3;4H\x1b[1K");
        assert_eq!(h.row_text(2), "    456789");
        h.feed(b"\x1b[4;1H0123456789\x1b[4;5H\x1b[2K");
        assert_eq!(h.row_text(3), "");

        // ED (`CSI 0 J` below, `CSI 2 J` all).
        h.feed(b"\x1b[2;1H\x1b[0J");
        assert_eq!(h.row_text(0), "AB  EF");
        assert_eq!(h.row_text(1), "");
        assert_eq!(h.row_text(2), "");

        // RIS (`ESC c`) clears screen, resets cursor to (0, 0), and resets modes.
        h.feed(b"\x1b[?2027h\x1b[?1h\x1bc");
        assert_eq!(h.row_text(0), "");
        assert_eq!(h.cursor(), Point::new(Line(0), Column(0)));
        assert!(!h.grapheme.mode_2027());
        assert!(!h.term.mode().contains(TermMode::APP_CURSOR));
    }

    #[test]
    fn osc_dynamic_color_set_query_and_reset_roundtrip() {
        let mut h = ConformanceHarness::new(40, 10);
        let default_fg = h.palette.lock().foreground;
        let default_red = h.palette.lock().ansi[1];

        // Query initial default FG (`OSC 10;?`) and ANSI color 1 (`OSC 4;1;?`).
        let r0 = h.feed(b"\x1b]10;?\x1b\\\x1b]4;1;?\x1b\\");
        assert_eq!(
            r0,
            vec![
                format!(
                    "\x1b]10;rgb:{0:02x}{0:02x}/{1:02x}{1:02x}/{2:02x}{2:02x}\x1b\\",
                    default_fg.r, default_fg.g, default_fg.b
                )
                .into_bytes(),
                format!(
                    "\x1b]4;1;rgb:{0:02x}{0:02x}/{1:02x}{1:02x}/{2:02x}{2:02x}\x1b\\",
                    default_red.r, default_red.g, default_red.b
                )
                .into_bytes(),
            ]
        );

        // Set dynamic overrides via `OSC 10;#112233` and `OSC 4;1;#445566`, then query.
        let r1 = h.feed(b"\x1b]10;#112233\x1b\\\x1b]4;1;#445566\x1b\\\x1b]10;?\x1b\\\x1b]4;1;?\x1b\\");
        assert_eq!(
            r1,
            vec![
                b"\x1b]10;rgb:1111/2222/3333\x1b\\".to_vec(),
                b"\x1b]4;1;rgb:4444/5555/6666\x1b\\".to_vec(),
            ]
        );

        // Reset via `OSC 110` and `OSC 104;1`, then verify queries revert to palette defaults.
        let r2 = h.feed(b"\x1b]110\x1b\\\x1b]104;1\x1b\\\x1b]10;?\x1b\\\x1b]4;1;?\x1b\\");
        assert_eq!(r2, r0);
    }

    #[test]
    fn csi_u_keyboard_protocol_stack_and_encoding_roundtrip() {
        let mut h = ConformanceHarness::new(40, 10);

        // Default keyboard mode is 0.
        assert_eq!(h.feed(b"\x1b[?u"), vec![b"\x1b[?0u".to_vec()]);

        // Push DISAMBIGUATE_ESC_CODES (1), query, verify key encoding, then pop.
        assert_eq!(h.feed(b"\x1b[>1u\x1b[?u"), vec![b"\x1b[?1u".to_vec()]);
        let mode = *h.term.mode();
        assert!(mode.contains(TermMode::DISAMBIGUATE_ESC_CODES));
        assert_eq!(
            encode_key(
                "enter",
                None,
                KeyModifiers {
                    shift: true,
                    ..Default::default()
                },
                mode,
            ),
            Some(b"\x1b[13;2u".to_vec())
        );

        assert_eq!(h.feed(b"\x1b[<1u\x1b[?u"), vec![b"\x1b[?0u".to_vec()]);
        assert!(!h.term.mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
    }

    #[test]
    fn utf8_continuation_bytes_never_corrupt_protocol_scanners_or_plain_text_filter() {
        let mut h = ConformanceHarness::new(60, 6);

        // Contains UTF-8 continuation bytes 0x90 (А), 0x9B (Л), 0x9C (М / ✨), 0x9D (Н / ╝), 0x9F (😀 / 🚀 / 🇸🇪).
        let payload = "\x1b[?2027h😀🚀🇸🇪 АЛМН ╝ ✨\x1b[1;34m\x1bP$qm\x1b\\\x1b[?2027$p";
        let replies = h.feed(payload.as_bytes());
        assert_eq!(
            replies,
            vec![
                b"\x1b[?2027;1$y".to_vec(),
                b"\x1bP1$r0;1;34m\x1b\\".to_vec(),
            ]
        );
        assert!(h.row_text(0).contains("😀🚀🇸🇪 АЛМН ╝ ✨"));

        // Plain-text filter (used by session logger & triggers) must preserve every UTF-8 byte intact.
        let mut filter = AnsiPlainTextFilter::default();
        let mut out = Vec::new();
        filter.filter(
            "\x1b[32mDeploy 😀🚀🇸🇪 ✨ АЛМН ╝ done\x1b[0m\n".as_bytes(),
            &mut out,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Deploy 😀🚀🇸🇪 ✨ АЛМН ╝ done\n"
        );
    }

    #[test]
    fn vt420_rectangular_ops_fill_erase_copy_overlap_decom_and_attrs() {
        let mut h = ConformanceHarness::new(10, 6);
        h.feed(b"0123456789\r\nABCDEFGHIJ\r\n0123456789\r\nABCDEFGHIJ");
        h.feed(b"\x1b[1;1H");
        let cursor_before = h.cursor();

        // DECFRA (`CSI 35 ; 2 ; 3 ; 3 ; 5 $ x`): fill '#' (35) in rows 2..=3, cols 3..=5 with bold SGR.
        h.feed(b"\x1b[1m\x1b[35;2;3;3;5$x\x1b[0m");
        assert_eq!(h.cursor(), cursor_before);
        assert_eq!(h.row_text(0), "0123456789");
        assert_eq!(h.row_text(1), "AB###FGHIJ");
        assert_eq!(h.row_text(2), "01###56789");
        assert!(h.term.grid()[Line(1)][Column(2)].flags.contains(Flags::BOLD));

        // DECSERA (`CSI 2 ; 4 ; 2 ; 4 $ {`): erases char to space while preserving BOLD attribute.
        h.feed(b"\x1b[2;4;2;4${");
        assert_eq!(h.row_text(1), "AB# #FGHIJ");
        assert!(h.term.grid()[Line(1)][Column(3)].flags.contains(Flags::BOLD));

        // DECERA (`CSI 3 ; 3 ; 3 ; 5 $ z`): erases chars and resets flags.
        h.feed(b"\x1b[3;3;3;5$z");
        assert_eq!(h.row_text(2), "01   56789");
        assert!(!h.term.grid()[Line(2)][Column(2)].flags.contains(Flags::BOLD));

        // DECCRA overlapping copy: copy rows 1..=2, cols 1..=4 -> rows 1..=2, cols 2..=5.
        h.feed(b"\x1b[1;1;2;4;1;1;2;1$v");
        assert_eq!(h.row_text(0), "0012356789");
        assert_eq!(h.row_text(1), "AAB# FGHIJ");

        // DECCARA (`$ r`) sets INVERSE and DECRARA (`$ t`) toggles BOLD on row 4 cols 2..=4.
        h.feed(b"\x1b[4;2;4;4;7$r\x1b[4;2;4;4;1$t");
        assert!(
            h.term.grid()[Line(3)][Column(1)]
                .flags
                .contains(Flags::INVERSE | Flags::BOLD)
        );
        assert!(!h.term.grid()[Line(3)][Column(0)].flags.contains(Flags::INVERSE));
        // Toggle BOLD back off with DECRARA.
        h.feed(b"\x1b[4;2;4;4;1$t");
        assert!(!h.term.grid()[Line(3)][Column(1)].flags.contains(Flags::BOLD));
        assert!(h.term.grid()[Line(3)][Column(1)].flags.contains(Flags::INVERSE));

        // DECOM (Origin Mode) offsets DECFRA inside scroll region (rows 3..=5).
        h.feed(b"\x1b[3;5r\x1b[?6h\x1b[42;1;1;1;3$x");
        assert_eq!(&h.row_text(2)[..3], "***");

        // Wide-character boundary cleanup: filling col 2 (spacer of '中' at cols 1..2) clears col 1.
        let mut w = ConformanceHarness::new(8, 2);
        w.feed("中AB".as_bytes());
        w.feed(b"\x1b[88;1;2;1;2$x");
        assert_eq!(w.term.grid()[Line(0)][Column(0)].c, ' ');
        assert!(!w.term.grid()[Line(0)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(w.term.grid()[Line(0)][Column(1)].c, 'X');
    }

    #[test]
    fn sixel_xtsmgraphics_decrqm_and_split_dcs_placement_end_to_end() {
        let mut h = ConformanceHarness::new(80, 24);

        // XTSMGRAPHICS color register & geometry queries + Sixel DECRQM modes 80 and 8452.
        let r = h.feed(b"\x1b[?1;1S\x1b[?2;1S\x1b[?2;4S\x1b[?80$p\x1b[?8452h\x1b[?8452$p");
        assert_eq!(
            r,
            vec![
                b"\x1b[?1;0;1024S".to_vec(),
                b"\x1b[?2;0;640;480S".to_vec(),
                b"\x1b[?2;0;4096;4096S".to_vec(),
                b"\x1b[?80;2$y".to_vec(),
                b"\x1b[?8452;1$y".to_vec(),
            ]
        );

        // Split-chunk Sixel DCS capture through ProtocolInterceptor -> GraphicsStore::handle_sixel.
        let s1 = h.interceptor.scan(b"\x1bP0;1;0q\"1;1;16;16#1;2;100;0;0");
        assert!(s1.sixel_commands.is_empty());
        let s2 = h.interceptor.scan(b"#1!16~-#1!16~\x1b\\");
        assert_eq!(s2.sixel_commands.len(), 1);

        let mut store = crate::graphics::GraphicsStore::new();
        let outcome = store.handle_sixel(&s2.sixel_commands[0].payload, [0, 0, 0, 255], 0, 0, 8, 16, 80, false);
        assert!(outcome.dirty);
        assert_eq!(outcome.cursor_advance_rows, 1);
        assert_eq!(outcome.placed_cols, 2);
        assert!(!s2.sixel_commands[0].display_mode);
        assert!(s2.sixel_commands[0].cursor_right);
        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].image.width, 16);
        assert_eq!(visible[0].image.height, 16);
        assert_eq!(visible[0].cols, 2);
        assert_eq!(visible[0].rows, 1);

        // DECSDM (`?80 h`) flag is captured on the emitted SixelCommand.
        let s3 = h.interceptor.scan(b"\x1b[?80h\x1bPq\"1;1;8;6#1~-\x1b\\");
        assert_eq!(s3.sixel_commands.len(), 1);
        assert!(s3.sixel_commands[0].display_mode);
        assert!(s3.sixel_commands[0].cursor_right);
    }

    #[test]
    fn modify_other_keys_set_query_and_reset_roundtrip() {
        let mut h = ConformanceHarness::new(40, 10);

        let r0 = h.feed(b"\x1b[?4m");
        assert_eq!(r0, vec![b"\x1b[>4;0m".to_vec()]);
        assert_eq!(h.modify_other_keys.load(Ordering::Acquire), 0);

        let r1 = h.feed(b"\x1b[>4;2m\x1b[?4m");
        assert_eq!(r1, vec![b"\x1b[>4;2m".to_vec()]);
        assert_eq!(h.modify_other_keys.load(Ordering::Acquire), 2);

        // DECSTR soft reset clears modifyOtherKeys back to 0.
        let r2 = h.feed(b"\x1b[!p\x1b[?4m");
        assert_eq!(r2, vec![b"\x1b[>4;0m".to_vec()]);
        assert_eq!(h.modify_other_keys.load(Ordering::Acquire), 0);

        // Level 1 set and RIS full reset.
        let r3 = h.feed(b"\x1b[>4;1m\x1b[?4m");
        assert_eq!(r3, vec![b"\x1b[>4;1m".to_vec()]);
        let r4 = h.feed(b"\x1bc\x1b[?4m");
        assert_eq!(r4, vec![b"\x1b[>4;0m".to_vec()]);
    }

    #[test]
    fn decsca_protection_with_decsel_decsed_decsera_and_decrqss() {
        let mut h = ConformanceHarness::new(10, 3);

        // Write unprotected `AA`, protected `BB`, unprotected `CC` and verify DECRQSS `"q"`.
        let r = h.feed(b"AA\x1b[1\"q\x1bP$q\"q\x1b\\BB\x1b[2\"q\x1bP$q\"q\x1b\\CC");
        assert_eq!(
            r,
            vec![
                b"\x1bP1$r1\"q\x1b\\".to_vec(),
                b"\x1bP1$r0\"q\x1b\\".to_vec(),
            ]
        );
        assert_eq!(h.row_text(0), "AABBCC");

        // DECSEL 2 (`CSI ? 2 K`) erases only unprotected cells, leaving `BB` intact.
        h.feed(b"\x1b[?2K");
        assert_eq!(h.row_text(0), "  BB");

        // Write protected text on row 2 with bold SGR, then unprotected text with bold SGR,
        // and verify DECSERA skips protected cells while clearing unprotected chars & keeping SGR.
        h.feed(b"\x1b[2;1H\x1b[1m\x1b[1\"qPP\x1b[0\"qUU\x1b[0m");
        h.feed(b"\x1b[2;1;2;4${");
        assert_eq!(h.row_text(1), "PP");
        assert!(h.term.grid()[Line(1)][Column(2)].flags.contains(Flags::BOLD));

        // DECSED 2 (`CSI ? 2 J`) across display leaves protected cells on both rows intact.
        h.feed(b"\x1b[1;1HXX\x1b[?2J");
        assert_eq!(h.row_text(0), "  BB");
        assert_eq!(h.row_text(1), "PP");

        // Non-selective EL (`CSI 2 K`) still erases protected cells per VT220.
        h.feed(b"\x1b[1;1H\x1b[2K");
        assert_eq!(h.row_text(0), "");
    }

    #[test]
    fn declrmm_decslrm_decic_decdc_and_decom_rect_ops() {
        let mut h = ConformanceHarness::new(10, 4);

        // Initially DECLRMM is off: DECRQM ?69$p -> 2$y, DECRQSS s -> 0$r.
        let r0 = h.feed(b"\x1b[?69$p\x1bP$qs\x1b\\");
        assert_eq!(
            r0,
            vec![b"\x1b[?69;2$y".to_vec(), b"\x1bP0$r\x1b\\".to_vec()]
        );

        // Enable DECLRMM (`?69 h`) and set left/right margins `3..=6` (`DECSLRM`).
        let r1 = h.feed(b"\x1b[?69h\x1b[3;6s\x1b[?69$p\x1bP$qs\x1b\\");
        assert_eq!(
            r1,
            vec![b"\x1b[?69;1$y".to_vec(), b"\x1bP1$r3;6s\x1b\\".to_vec()]
        );

        // Populate row 1 with `0123456789`, then insert 1 column (`DECIC`) at col 4 (1-based).
        // Only columns 4..=6 (`345`) shift right to ` 34` while cols 1..=3 (`012`) & 7..=10 (`6789`) stay intact.
        h.feed(b"\x1b[1;1H0123456789\x1b[1;4H\x1b[1'}");
        assert_eq!(h.row_text(0), "012 346789");

        // Delete 1 column (`DECDC`) at col 4 -> shifts `34` left and blanks col 6, preserving `6789`.
        h.feed(b"\x1b[1;4H\x1b[1'~");
        assert_eq!(h.row_text(0), "01234 6789");

        // DECOM + DECFRA fills relative to `(top, left)` margins (`rows 2..=3, cols 3..=6`).
        h.feed(b"\x1b[2;3r\x1b[?6h\x1b[35;1;1;2;2$x");
        assert_eq!(h.row_text(1), "  ##");
        assert_eq!(h.row_text(2), "  ##");

        // Disabling DECLRMM resets margins and DECRQSS s returns invalid.
        let r2 = h.feed(b"\x1b[?69l\x1b[?69$p\x1bP$qs\x1b\\");
        assert_eq!(
            r2,
            vec![b"\x1b[?69;2$y".to_vec(), b"\x1bP0$r\x1b\\".to_vec()]
        );
    }

    #[test]
    fn vt100_double_width_double_height_and_rtl_bidi_in_render_snapshot() {
        let mut h = ConformanceHarness::new(20, 5);
        h.feed(b"\x1b#6WIDE\r\n\x1b#3TALL\r\n\x1b#4TALL\r\n\x1b#5NORMAL\r\n");
        h.feed("hi \u{05E9}\u{05DC}\u{05D5}\u{05DD} ok".as_bytes());

        let pal = h.palette.lock().clone();
        let snap = crate::build_render_snapshot_with_attrs(
            &h.term,
            &pal,
            Some(h.grapheme.line_attrs()),
        );

        assert_eq!(snap.row_line_attr(0), LineWidthAttr::DoubleWidth);
        assert_eq!(snap.row_line_attr(1), LineWidthAttr::DoubleHeightTop);
        assert_eq!(snap.row_line_attr(2), LineWidthAttr::DoubleHeightBottom);
        assert_eq!(snap.row_line_attr(3), LineWidthAttr::Single);
        assert_eq!(snap.row_line_attr(4), LineWidthAttr::Single);

        // Row 4: `"hi שלום ok"` -> Latin stays LTR, Hebrew run visually reversed (`םולש`).
        let row4: String = snap.row_cells(4).iter().map(|c| c.ch).collect();
        assert_eq!(row4, "hi\u{05DD}\u{05D5}\u{05DC}\u{05E9}ok");
        // Verify exact column positions of reversed Hebrew run (cols 3, 4, 5, 6).
        let hebrew_cols: Vec<(char, u16)> = snap
            .row_cells(4)
            .iter()
            .filter(|c| !c.ch.is_ascii())
            .map(|c| (c.ch, c.col))
            .collect();
        assert_eq!(
            hebrew_cols,
            vec![('\u{05DD}', 3), ('\u{05D5}', 4), ('\u{05DC}', 5), ('\u{05E9}', 6)]
        );
    }

    #[test]
    fn keyboard_mode_stack_overflow_never_panics() {
        let mut h = ConformanceHarness::new(20, 4);
        // Pushing > 4096 keyboard modes without pushing titles previously triggered an OOB panic
        // in `alacritty_terminal`'s overflow path (`title_stack.remove(0)`).
        let mut flood = Vec::with_capacity(5000 * 6);
        for i in 0..5000u16 {
            let flags = if i % 2 == 0 { 1 } else { 3 };
            flood.extend_from_slice(format!("\x1b[>{flags}u").as_bytes());
        }
        h.feed(&flood);
        let r = h.feed(b"\x1b[?u");
        assert_eq!(r, vec![b"\x1b[?3u".to_vec()]);
        // Popping returns to the prior pushed entry (1) and eventually to 0.
        h.feed(b"\x1b[<1u");
        assert_eq!(h.feed(b"\x1b[?u"), vec![b"\x1b[?1u".to_vec()]);
        h.feed(b"\x1b[<9999u");
        assert_eq!(h.feed(b"\x1b[?u"), vec![b"\x1b[?0u".to_vec()]);
    }

    #[test]
    fn ed1_on_row_1_erases_row_0() {
        let mut h = ConformanceHarness::new(10, 4);
        h.feed(b"ROWZERO\r\nROWONE");
        assert_eq!(h.row_text(0), "ROWZERO");
        assert_eq!(h.row_text(1), "ROWONE");

        // Cursor at row 1 (1-based: 2), col 3 (1-based: 3): `CSI 1 J` (ED 1) must erase ALL of
        // row 0 as well as row 1 cols 0..=2.
        h.feed(b"\x1b[2;3H\x1b[1J");
        assert_eq!(h.row_text(0), "");
        assert_eq!(h.row_text(1), "   ONE");
    }

    #[test]
    fn decslrm_preserves_saved_cursor_and_respects_cha_and_cr() {
        let mut h = ConformanceHarness::new(12, 4);
        // Save cursor at (row 2, col 5) via ESC 7.
        h.feed(b"\x1b[3;6H\x1b7");
        // Enable DECLRMM and set margins 3..=8 (`CSI 3 ; 8 s`). Must NOT clobber saved cursor!
        h.feed(b"\x1b[?69h\x1b[3;8s");
        // Restore cursor via ESC 8 -> must return to (2, 5).
        h.feed(b"\x1b8");
        assert_eq!(h.term.grid().cursor.point, Point::new(Line(2), Column(5)));

        // Carriage return (`\r`) inside margins stops at left margin (col 2, 0-based).
        h.feed(b"\r");
        assert_eq!(h.term.grid().cursor.point.column, Column(2));

        // With DECOM (`?6 h`) + DECLRMM, CHA (`CSI 2 G`) is relative to left margin (col 2 + 1 = 3).
        h.feed(b"\x1b[?6h\x1b[2G");
        assert_eq!(h.term.grid().cursor.point.column, Column(3));
    }

    #[test]
    fn alt_screen_switch_isolates_protected_cells_and_line_attrs() {
        let mut h = ConformanceHarness::new(10, 4);
        // Primary screen: mark protected text and double-width line attribute on row 0.
        h.feed(b"\x1b#6\x1b[1\"qPROT\x1b[0\"q");
        assert_eq!(
            h.grapheme.line_attrs().get(&0).copied(),
            Some(LineWidthAttr::DoubleWidth)
        );
        assert!(h.grapheme.is_cell_protected(0, 0));

        // Enter alt screen (`?1049 h`): neither primary protected cells nor line attrs leak in.
        h.feed(b"\x1b[?1049h");
        assert!(h.grapheme.line_attrs().is_empty());
        assert!(!h.grapheme.is_cell_protected(0, 0));

        // Write unprotected text on alt screen at (0, 0); DECSEL must erase it cleanly.
        h.feed(b"ALT\x1b[?2K");
        assert_eq!(h.row_text(0), "");

        // Exit alt screen (`?1049 l`): primary screen's protected cells & line attrs are restored.
        h.feed(b"\x1b[?1049l");
        assert_eq!(
            h.grapheme.line_attrs().get(&0).copied(),
            Some(LineWidthAttr::DoubleWidth)
        );
        assert!(h.grapheme.is_cell_protected(0, 0));

        // Non-selective `EL 0` (`CSI 0 K`) from col 2 clears protection on cols 2.. while keeping 0..2.
        h.feed(b"\x1b[1;3H\x1b[0K");
        assert!(h.grapheme.is_cell_protected(0, 0));
        assert!(!h.grapheme.is_cell_protected(0, 2));
    }

    #[test]
    fn decsera_clears_zerowidth_and_decic_decdc_sanitize_wide_edges() {
        let mut h = ConformanceHarness::new(8, 3);
        // Write a combining cluster `e\u{0301}` on row 0 col 0 (unprotected), then erase via DECSERA.
        h.feed("e\u{0301}X".as_bytes());
        assert!(h.term.grid()[Line(0)][Column(0)].zerowidth().is_some());
        h.feed(b"\x1b[1;1;1;1${");
        assert_eq!(h.term.grid()[Line(0)][Column(0)].c, ' ');
        assert!(
            h.term.grid()[Line(0)][Column(0)]
                .zerowidth()
                .is_none_or(|z| z.is_empty()),
            "DECSERA must clear combining marks on erased cells"
        );

        // DECDC cutting through the middle of a wide char must not leave a dangling spacer at col 0.
        h.feed("\x1b[2;1H日本語".as_bytes());
        h.feed(b"\x1b[2;1H\x1b[1'~");
        assert!(
            !h.term.grid()[Line(1)][Column(0)]
                .flags
                .contains(Flags::WIDE_CHAR_SPACER),
            "DECDC must not leave an orphaned WIDE_CHAR_SPACER"
        );
    }
}
