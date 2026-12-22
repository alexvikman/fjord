//! Strict VT / ECMA-48 conformance extensions layered cleanly over `alacritty_terminal`:
//! - `DECSTR` (`CSI ! p`) — Soft Terminal Reset preserving screen contents, scrollback, and live cursor.
//! - `DECRQSS` (`DCS $ q <Pt> ST`) — Request Selection or Setting for SGR (`m`), `DECSTBM` (`r`),
//!   `DECSCUSR` (` q`), `DECSCA` (`"q`), and `DECSCL` (`"p`), plus `0$r` for unsupported queries.
//! - Exact mid-chunk byte-order dispatch so sequences such as
//!   `SGR -> DECRQSS -> DECSTR -> DECRQSS` observe exact state transitions even when split across
//!   arbitrary PTY/SSH read boundaries.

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
}

/// Persistent streaming state for inline protocol extensions (`DECSTR` & `DECRQSS`)
/// executed in exact byte-stream order alongside `vte::ansi::Processor`.
///
/// Uses strictly 7-bit `ESC` introducers so UTF-8 continuation bytes (`0x80..=0xBF`,
/// including `0x90`, `0x9B`, `0x9C`, `0x9D`, `0x9F` in emojis and Cyrillic/Unicode text)
/// can never trigger false control-sequence transitions.
#[derive(Debug, Default)]
pub(crate) struct InlineExtState {
    state: ExtScanState,
    csi_buf: Vec<u8>,
    csi_overflow: bool,
    dcs_buf: Vec<u8>,
    dcs_overflow: bool,
}

impl InlineExtState {
    pub(crate) fn new() -> Self {
        Self {
            state: ExtScanState::Ground,
            csi_buf: Vec::with_capacity(MAX_EXT_CSI_BUF),
            csi_overflow: false,
            dcs_buf: Vec::with_capacity(MAX_EXT_DCS_BUF),
            dcs_overflow: false,
        }
    }

    #[inline]
    pub(crate) fn is_ground(&self) -> bool {
        self.state == ExtScanState::Ground
    }

    fn enter_esc(&mut self, b: u8) {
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
                self.state = ExtScanState::EscIntermediate;
            }
            _ => {
                self.state = ExtScanState::Ground;
            }
        }
    }

    fn feed_byte(&mut self, b: u8) -> Option<InlineExtEvent> {
        if (b == 0x18 || b == 0x1a) && self.state != ExtScanState::Ground {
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
                0x1b => self.state = ExtScanState::Esc,
                0x20..=0x2f => {}
                0x30..=0x7e => self.state = ExtScanState::Ground,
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
pub(crate) fn apply_soft_reset<T: EventListener>(term: &mut Term<T>, grapheme: &mut GraphemeState) {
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

    // Reset DEC Mode 2027 grapheme state and tracked scroll region.
    grapheme.reset_all();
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
        // DECSCA — Select Character Protection Attribute (not protected = 0)
        b"\"q" => b"\x1bP1$r0\"q\x1b\\".to_vec(),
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
    pub(crate) resize_gen: u64,
}

impl InlineExtState {
    /// Advance `vte::ansi::Processor` over `bytes` with `FjordTermHandler`, executing inline
    /// `DECSTR` (`CSI ! p`), `DECRQSS` (`DCS $ q <Pt> ST`), and VT420 rectangular operations
    /// at their exact byte positions.
    ///
    /// When `hint_has_ext` is `false` and the scanner is in `Ground` state (e.g. `ProtocolInterceptor`
    /// already confirmed the chunk contains no inline extensions or trailing partial sequence),
    /// skips the inline byte-scan entirely and dispatches straight into `vte::ansi::Processor`.
    pub(crate) fn advance_term<T, F>(
        &mut self,
        parser: &mut ansi::Processor,
        term: &mut Term<T>,
        ctx: AdvanceContext<'_>,
        hint_has_ext: bool,
        bytes: &[u8],
        emit_reply: &mut F,
    ) where
        T: EventListener,
        F: FnMut(Vec<u8>),
    {
        // Fast path: skip byte scanning when no inline extensions or partial sequences are present.
        if self.is_ground() && (!hint_has_ext || memchr::memchr(0x1b, bytes).is_none()) {
            let mut handler = FjordTermHandler::with_context(
                term,
                ctx.grapheme,
                ctx.dynamic_colors,
                ctx.resize_gen,
            );
            parser.advance(&mut handler, bytes);
            return;
        }

        let mut segment_start = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            if let Some(event) = self.feed_byte(b) {
                let end_inclusive = idx + 1;
                {
                    let mut handler = FjordTermHandler::with_context(
                        term,
                        ctx.grapheme,
                        ctx.dynamic_colors,
                        ctx.resize_gen,
                    );
                    parser.advance(&mut handler, &bytes[segment_start..end_inclusive]);
                }
                match event {
                    InlineExtEvent::SoftReset => {
                        apply_soft_reset(term, ctx.grapheme);
                    }
                    InlineExtEvent::Decrqss(query) => {
                        let reply =
                            format_decrqss_reply(term, ctx.grapheme, ctx.resize_gen, &query);
                        emit_reply(reply);
                    }
                    InlineExtEvent::RectOp { kind, params } => {
                        apply_rect_op(term, ctx.grapheme, ctx.resize_gen, kind, &params);
                    }
                }
                segment_start = end_inclusive;
            }
        }

        if segment_start < bytes.len() {
            let mut handler = FjordTermHandler::with_context(
                term,
                ctx.grapheme,
                ctx.dynamic_colors,
                ctx.resize_gen,
            );
            parser.advance(&mut handler, &bytes[segment_start..]);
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
) -> Option<(usize, usize, usize)> {
    let lines = term.screen_lines();
    let cols = term.columns();
    if lines == 0 || cols == 0 {
        return None;
    }
    if term.mode().contains(TermMode::ORIGIN) {
        let (top, bottom) = grapheme.effective_scroll_region(lines, resize_gen);
        Some((top - 1, bottom - 1, cols))
    } else {
        Some((0, lines - 1, cols))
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
    let (min_row, max_row, cols) = rect_bounds(term, grapheme, resize_gen)?;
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
    let left = (left_1 - 1).min(cols - 1);
    let right = match right_1 {
        Some(r) => (r - 1).min(cols - 1),
        None => cols - 1,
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
            for r in top..=bottom {
                clean_split_wide_edges(term, r, left, right, cols, bg);
                let row = &mut term.grid_mut()[Line(r as i32)];
                for c in left..=right {
                    row[Column(c)] = template.clone();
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
                }
            }
            term.selection = None;
        }
        RectOpKind::SelectiveErase => {
            // DECSERA (`CSI Pt ; Pl ; Pb ; Pr $ {`): erase characters to spaces while preserving SGR.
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
                    let cell = &mut row[Column(c)];
                    cell.c = ' ';
                    cell.flags.remove(
                        Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER,
                    );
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
            let Some((min_row, max_row, cols)) = rect_bounds(term, grapheme, resize_gen) else {
                return;
            };
            let dst_top_1 = get(5).filter(|&v| v > 0).unwrap_or(1);
            let dst_left_1 = get(6).filter(|&v| v > 0).unwrap_or(1);
            let dst_top = min_row + dst_top_1 - 1;
            let dst_left = dst_left_1 - 1;
            if dst_top > max_row || dst_left >= cols {
                return;
            }

            let height = (src_bottom - src_top + 1).min(max_row - dst_top + 1);
            let width = (src_right - src_left + 1).min(cols - dst_left);
            if height == 0 || width == 0 {
                return;
            }

            // Snapshot source rectangle first so overlapping copies are exact.
            let mut snapshot = Vec::with_capacity(height * width);
            {
                let grid = term.grid();
                for dr in 0..height {
                    let row = &grid[Line((src_top + dr) as i32)];
                    for dc in 0..width {
                        let mut cell = row[Column(src_left + dc)].clone();
                        cell.flags.remove(Flags::WRAPLINE);
                        snapshot.push(cell);
                    }
                }
            }

            let bg = term.grid().cursor.template.bg;
            for dr in 0..height {
                let target_row = dst_top + dr;
                clean_split_wide_edges(term, target_row, dst_left, dst_left + width - 1, cols, bg);
                let row = &mut term.grid_mut()[Line(target_row as i32)];
                for dc in 0..width {
                    row[Column(dst_left + dc)] = snapshot[dr * width + dc].clone();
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
        palette: Arc<Mutex<TerminalPalette>>,
        resize_gen: Arc<AtomicU64>,
    }

    impl ConformanceHarness {
        fn new(cols: usize, rows: usize) -> Self {
            let pending_replies = Arc::new(Mutex::new(Vec::new()));
            let palette = Arc::new(Mutex::new(TerminalPalette::slate_dark()));
            let dynamic_colors = Arc::new(Mutex::new(Colors::default()));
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
                palette,
                resize_gen: Arc::new(AtomicU64::new(0)),
            }
        }

        fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
            let scan = self.interceptor.scan(bytes);
            let mut all_replies = scan.replies;
            let safe = if self.osc_guard.is_active() || scan.has_osc {
                self.osc_guard.filter(bytes, &mut self.osc_scratch)
            } else {
                bytes
            };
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
                    resize_gen: rgen,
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
        let outcome = store.handle_sixel(&s2.sixel_commands[0], [0, 0, 0, 255], 0, 0, 8, 16, 80, false);
        assert!(outcome.dirty);
        assert_eq!(outcome.cursor_advance_rows, 1);
        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].image.width, 16);
        assert_eq!(visible[0].image.height, 16);
        assert_eq!(visible[0].cols, 2);
        assert_eq!(visible[0].rows, 1);
    }

}
