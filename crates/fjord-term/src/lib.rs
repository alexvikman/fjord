//! Terminal emulation engine for Fjord, built on `alacritty_terminal`.

#![forbid(unsafe_code)]

mod conformance;
mod fast_path;
mod grapheme;
pub mod graphics;
pub mod input;
pub mod palette;
mod protocol;
pub mod session_extras;
mod sixel;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Config as TermConfig, TermMode, point_to_viewport, viewport_to_point};
use alacritty_terminal::vte::ansi::{self, Color as AnsiColor, CursorShape, Handler, NamedColor};
use fjord_ssh::pty::{LocalPtyConfig, LocalPtySession};
use fjord_ssh::ssh::{SshConfig, SshSession};
use fjord_ssh::{SessionError, SessionExit, SessionSize, SessionTransport};
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder};
use tracing::{debug, warn};

const MAX_OSC52_CLIPBOARD_BYTES: usize = 64 * 1024;
const MAX_PTY_WRITE_REPLY_BYTES: usize = 4 * 1024;
const MAX_PASTE_BYTES: usize = 1024 * 1024;
const MAX_SEARCH_MATCHES: usize = 10_000;
const MAX_REGEX_SIZE_BYTES: usize = 1024 * 1024;
const MAX_URL_LEN: usize = 2048;

/// A clickable HTTP(S) URL detected on a visible viewport row (or across soft-wrapped rows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlMatch {
    /// Primary viewport row index (`0..screen_lines`) under the hovered cell.
    pub row: usize,
    /// Inclusive start column index on `row`.
    pub start_col: usize,
    /// Exclusive end column index on `row`.
    pub end_col: usize,
    /// All visible `(viewport_row, start_col, end_col)` segments when the URL spans wrapped rows.
    pub spans: Vec<(usize, usize, usize)>,
    /// Validated `http://` or `https://` URL string.
    pub url: String,
    /// True when the link came from an explicit `OSC 8` escape sequence.
    pub is_osc8: bool,
    /// Visible cell text covered by the link (captured for `OSC 8` spoofing detection).
    pub visible_text: Option<String>,
}

/// Inspect a `UrlMatch` for phishing/homograph risks before opening it in a browser.
///
/// Fails closed if the host cannot be cleanly extracted, and returns `Some(reason)` when:
/// - The target URL contains userinfo (`@`), backslashes, or Bidi/invisible format characters,
/// - The target host contains Punycode (`xn--`) or non-ASCII characters (IDN homograph risk), or
/// - An `OSC 8` link displays a visible URL/domain that differs from the actual destination host.
pub fn suspicious_url_reason(link: &UrlMatch) -> Option<String> {
    if !is_safe_http_url(&link.url) {
        return Some("URL contains disallowed characters or an unsupported scheme.".to_string());
    }

    let Some((authority, raw_host)) = extract_url_authority_and_host(&link.url) else {
        return Some("URL host could not be parsed cleanly.".to_string());
    };
    if authority.contains('@') {
        return Some(
            "URL contains embedded credentials or userinfo (`@`), which is commonly used for domain spoofing."
                .to_string(),
        );
    }
    let actual_host = raw_host.to_ascii_lowercase();

    if actual_host.contains("xn--")
        || actual_host.contains('%')
        || !actual_host.is_ascii()
        || (!actual_host.contains(':')
            && !actual_host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
    {
        return Some(format!(
            "Target host `{actual_host}` uses Punycode, percent-encoding, or non-ASCII characters (potential lookalike domain)."
        ));
    }

    if link.is_osc8
        && let Some(ref visible) = link.visible_text
    {
        for disp in extract_all_displayed_hosts(visible) {
            if disp != actual_host && !actual_host.ends_with(&format!(".{disp}")) {
                return Some(format!(
                    "Link text appears to point to `{disp}`, but actually opens `{actual_host}`."
                ));
            }
        }
    }

    None
}

fn strip_http_scheme_ci(url: &str) -> Option<&str> {
    let bytes = url.as_bytes();
    if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        Some(&url[8..])
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        Some(&url[7..])
    } else {
        None
    }
}

fn extract_url_authority_and_host(url: &str) -> Option<(&str, &str)> {
    let rest = strip_http_scheme_ci(url)?;
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[1..end]
    } else {
        host_port.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some((authority, host))
    }
}

fn extract_all_displayed_hosts(visible: &str) -> Vec<String> {
    // Strip invisible/format/bidi characters first so `g\u{200b}ithub.com` cannot evade detection.
    let cleaned: String = visible
        .chars()
        .filter(|&c| !is_disallowed_url_format_char(c))
        .collect();
    let mut hosts = Vec::new();
    for raw_token in cleaned.split_whitespace() {
        // Also inspect suffixes after prefixes like `Link:https://...` or `url=github.com`.
        let mut slices = vec![raw_token];
        if let Some(pos) = raw_token.find("https://").or_else(|| raw_token.find("http://"))
            && pos > 0
        {
            slices.push(&raw_token[pos..]);
        }
        for sep in [':', '='] {
            if let Some((_, after)) = raw_token.split_once(sep)
                && !after.is_empty()
                && !after.starts_with("//")
            {
                slices.push(after);
            }
        }
        // Strip leading non-ASCII emoji/icon prefixes (e.g. `🔒github.com`).
        let ascii_trimmed = raw_token.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        if !ascii_trimmed.is_empty() && ascii_trimmed != raw_token {
            slices.push(ascii_trimmed);
        }

        for candidate_raw in slices {
            let token = candidate_raw.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';' | '!' | '?'
                )
            });
            if token.is_empty() {
                continue;
            }
            if let Some((_, host)) = extract_url_authority_and_host(token) {
                let lower = host.to_ascii_lowercase();
                if !hosts.contains(&lower) {
                    hosts.push(lower);
                }
                continue;
            }
            // Detect bare domain-like labels such as `github.com/org/repo`.
            let Some(candidate) = token.split(['/', '\\', '?', '#']).next() else {
                continue;
            };
            let candidate = candidate.trim().trim_end_matches('.');
            if candidate.contains('.')
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
                && let Some(host) = candidate.split(':').next()
                && let Some(tld) = host.rsplit('.').next()
                && tld.len() >= 2
                && tld.chars().all(|c| c.is_ascii_alphabetic())
            {
                let lower = host.to_ascii_lowercase();
                if !hosts.contains(&lower) {
                    hosts.push(lower);
                }
            }
        }
    }
    hosts
}

/// A single search match located inside the terminal's grid + scrollback history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    /// Grid line index (`-(history_size as i32) .. screen_lines as i32`).
    pub line: i32,
    /// Inclusive start column index.
    pub start_col: usize,
    /// Exclusive end column index.
    pub end_col: usize,
}

pub use alacritty_terminal::index::Side as CellSide;
pub use alacritty_terminal::selection::SelectionType as TermSelectionType;
pub use alacritty_terminal::term::TermMode as Mode;
pub use alacritty_terminal::vte::ansi::CursorShape as TermCursorShape;
pub use graphics::{RenderImagePlacement, TerminalImage};
pub use input::{
    KeyEncodeOptions, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind, encode_key,
    encode_key_event, encode_mouse_event, is_mouse_reporting_mode,
};
pub use palette::{RgbColor, TerminalPalette};
pub use protocol::{
    FileDropPolicy, InlineFileDropBatch, MAX_INLINE_FILE_DROP_BYTES, ProgressState,
    TerminalNotification, encode_inline_file_drop_data_uri, percent_encode_filename,
    prepare_inline_file_drops,
};
pub use session_extras::{
    TriggerActionKind, TriggerMatchEvent, TriggerRuleSpec, validate_trigger_regex,
};

/// Events forwarded from the terminal engine to the UI layer.
#[derive(Debug, Clone)]
pub enum TerminalEvent {
    Wakeup,
    /// Emitted when the underlying PTY or SSH transport produces genuine visible output
    /// (never emitted for local UI repaints, resizes, option updates, or pure control sequences).
    OutputActivity,
    /// Deferred wakeup used while a `DEC 2026` or transient `DECTCEM` (`CSI ? 25 l`) frame
    /// is in flight so the UI flushes automatically if the app never ends the block.
    DeferredWakeup(std::time::Duration),
    Title(String),
    ResetTitle,
    CwdChanged(PathBuf),
    ClipboardStore(String),
    Bell,
    Progress(ProgressState),
    Notification(TerminalNotification),
    /// Emitted when shell integration (`OSC 133;D`) reports a completed foreground command.
    CommandFinished {
        exit_code: Option<i32>,
        duration_secs: u64,
    },
    /// Emitted when a configured `Notify` or `Bell` output trigger matches live terminal output.
    TriggerMatched(TriggerMatchEvent),
    /// Emitted when a remote SSH interactive shell becomes live (on initial connect or reconnect).
    Connected,
    Exit(SessionExit),
}

/// A contiguous styled background rectangle in grid coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BgRect {
    pub row: usize,
    pub start_col: usize,
    pub col_span: usize,
    pub color: RgbColor,
}

/// Packed style flags for `RenderCell`.
pub const CELL_FLAG_BOLD: u8 = 1 << 0;
pub const CELL_FLAG_ITALIC: u8 = 1 << 1;
pub const CELL_FLAG_UNDERLINE: u8 = 1 << 2;
pub const CELL_FLAG_STRIKETHROUGH: u8 = 1 << 3;
pub const CELL_FLAG_WIDE: u8 = 1 << 4;
pub const CELL_FLAG_HAS_ZEROWIDTH: u8 = 1 << 5;

/// A single compact styled character cell in a rendered row (12 bytes packed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderCell {
    pub ch: char,
    pub col: u16,
    pub fg: RgbColor,
    pub flags: u8,
}

impl RenderCell {
    #[inline]
    pub fn col_usize(self) -> usize {
        self.col as usize
    }

    #[inline]
    pub fn bold(self) -> bool {
        (self.flags & CELL_FLAG_BOLD) != 0
    }

    #[inline]
    pub fn italic(self) -> bool {
        (self.flags & CELL_FLAG_ITALIC) != 0
    }

    #[inline]
    pub fn underline(self) -> bool {
        (self.flags & CELL_FLAG_UNDERLINE) != 0
    }

    #[inline]
    pub fn strikethrough(self) -> bool {
        (self.flags & CELL_FLAG_STRIKETHROUGH) != 0
    }

    #[inline]
    pub fn wide(self) -> bool {
        (self.flags & CELL_FLAG_WIDE) != 0
    }

    #[inline]
    pub fn has_zerowidth(self) -> bool {
        (self.flags & CELL_FLAG_HAS_ZEROWIDTH) != 0
    }
}

/// Rendered cursor metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderCursor {
    pub row: usize,
    pub col: usize,
    pub shape: CursorShape,
    pub visible: bool,
    pub focused: bool,
    /// True when the cursor rests on a double-width (`WIDE_CHAR`) cell.
    pub wide: bool,
}

/// Visual style for a terminal cell underline (`CSI 4:1..5 m`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnderlineKind {
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

/// Coalesced horizontal underline span with explicit style and color (`CSI 58 m`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnderlineSpan {
    pub row: usize,
    pub start_col: usize,
    pub col_span: usize,
    pub kind: UnderlineKind,
    pub color: RgbColor,
}

/// VT100 per-row double-width / double-height line attribute (`DECSWL`, `DECDWL`, `DECDHL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LineWidthAttr {
    #[default]
    Single,
    DoubleWidth,
    DoubleHeightTop,
    DoubleHeightBottom,
}

/// Lock-free, flat-buffer snapshot of visible terminal contents for GPU rendering.
///
/// All visible cells are stored in one contiguous `Vec<RenderCell>` indexed by `row_ranges`,
/// eliminating per-row heap allocations every frame, paired with per-row 64-bit content hashes
/// so the GPU renderer only re-shapes rows that actually changed.
#[derive(Debug, Clone)]
pub struct RenderSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub display_offset: usize,
    pub history_size: usize,
    pub background: RgbColor,
    pub bg_rects: Vec<BgRect>,
    /// Translucent highlight spans matched by active `TriggerActionKind::Highlight` rules.
    pub trigger_highlights: Vec<BgRect>,
    pub underline_spans: Vec<UnderlineSpan>,
    pub images: Vec<RenderImagePlacement>,
    pub cells: Vec<RenderCell>,
    /// Extra zero-width combining codepoints (NFD diacritics, emoji variation selectors, ZWJ)
    /// attached to specific cells in `cells`, sorted by cell index. Empty for ASCII frames.
    pub cell_zerowidth: Vec<(usize, String)>,
    pub row_ranges: Vec<(usize, usize)>,
    pub row_hashes: Vec<u64>,
    /// Optional per-row VT100 double-width/double-height attributes (`ESC # 3/4/5/6`).
    /// Empty when all visible rows are standard single-width (`LineWidthAttr::Single`).
    pub row_line_attrs: Vec<LineWidthAttr>,
    /// Optional dynamic cursor color override set via `OSC 12`.
    pub cursor_color: Option<RgbColor>,
    pub cursor: Option<RenderCursor>,
}

impl Default for RenderSnapshot {
    fn default() -> Self {
        Self {
            cols: 0,
            rows: 0,
            display_offset: 0,
            history_size: 0,
            background: RgbColor::new(0, 0, 0),
            bg_rects: Vec::new(),
            trigger_highlights: Vec::new(),
            underline_spans: Vec::new(),
            images: Vec::new(),
            cells: Vec::new(),
            cell_zerowidth: Vec::new(),
            row_ranges: Vec::new(),
            row_hashes: Vec::new(),
            row_line_attrs: Vec::new(),
            cursor_color: None,
            cursor: None,
        }
    }
}

impl RenderSnapshot {
    /// Visible non-blank cells on `row`.
    #[inline]
    pub fn row_cells(&self, row: usize) -> &[RenderCell] {
        let Some(&(start, end)) = self.row_ranges.get(row) else {
            return &[];
        };
        self.cells.get(start..end).unwrap_or(&[])
    }

    /// Base index into `self.cells` for the first cell of `row`.
    #[inline]
    pub fn row_base_index(&self, row: usize) -> usize {
        self.row_ranges.get(row).map_or(0, |&(start, _)| start)
    }

    /// Zero-width combining suffix attached to `cells[cell_idx]`, if any.
    #[inline]
    pub fn zerowidth_for_cell(&self, cell_idx: usize) -> Option<&str> {
        self.cell_zerowidth
            .binary_search_by_key(&cell_idx, |&(idx, _)| idx)
            .ok()
            .map(|pos| self.cell_zerowidth[pos].1.as_str())
    }

    /// 64-bit content hash for `row` (used for dirty-row GPU text shaping).
    #[inline]
    pub fn row_hash(&self, row: usize) -> u64 {
        self.row_hashes.get(row).copied().unwrap_or(0)
    }

    /// VT100 double-width / double-height attribute for visible `row`.
    #[inline]
    pub fn row_line_attr(&self, row: usize) -> LineWidthAttr {
        self.row_line_attrs
            .get(row)
            .copied()
            .unwrap_or(LineWidthAttr::Single)
    }
}

#[derive(Debug, Clone, Copy)]
struct TermDimensions {
    columns: usize,
    screen_lines: usize,
}

impl Dimensions for TermDimensions {
    fn total_lines(&self) -> usize {
        self.screen_lines
    }

    fn screen_lines(&self) -> usize {
        self.screen_lines
    }

    fn columns(&self) -> usize {
        self.columns
    }
}

const MAX_PENDING_STARTUP_REPLIES: usize = 16;
const MAX_REPLIES_PER_CHUNK: usize = 16;
const MAX_REPLY_BYTES_PER_CHUNK: usize = 4096;
const MAX_VTE_OSC_BYTES: usize = 128 * 1024;
const MAX_VTE_HYPERLINK_OSC_BYTES: usize = 4096;
pub(crate) const MAX_VTE_TITLE_OSC_BYTES: usize = 1024;

/// Reassembles valid multi-byte UTF-8 codepoints split across chunk boundaries before feeding
/// `vte::ansi::Processor`, preventing upstream `vte::Parser::advance_partial_utf8` from dropping
/// an immediately following ASCII byte (e.g. space or `ESC`) when a 2-byte UTF-8 character is
/// split right before `<ASCII><next multi-byte UTF-8>`.
#[derive(Default)]
struct Utf8ChunkAssembler {
    carry: [u8; 4],
    carry_len: usize,
}

impl Utf8ChunkAssembler {
    #[inline]
    fn has_carry(&self) -> bool {
        self.carry_len > 0
    }

    fn assemble<'a>(&mut self, input: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        if self.carry_len == 0 {
            let tail = incomplete_utf8_tail_len(input);
            if tail == 0 {
                return input;
            }
            let split = input.len() - tail;
            self.carry[..tail].copy_from_slice(&input[split..]);
            self.carry_len = tail;
            return &input[..split];
        }

        scratch.clear();
        scratch.reserve(self.carry_len + input.len());
        scratch.extend_from_slice(&self.carry[..self.carry_len]);
        scratch.extend_from_slice(input);
        self.carry_len = 0;

        let tail = incomplete_utf8_tail_len(scratch);
        if tail > 0 {
            let split = scratch.len() - tail;
            self.carry[..tail].copy_from_slice(&scratch[split..]);
            self.carry_len = tail;
            scratch.truncate(split);
        }
        scratch.as_slice()
    }
}

/// Returns the length (`1..=3`) of an incomplete valid UTF-8 sequence at the end of `bytes`,
/// or `0` if `bytes` ends on ASCII, a complete UTF-8 codepoint, or invalid UTF-8 bytes.
fn incomplete_utf8_tail_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    if len == 0 || bytes[len - 1] < 0x80 {
        return 0;
    }
    let max_back = len.min(3);
    for tail_len in 1..=max_back {
        let b = bytes[len - tail_len];
        if b < 0x80 {
            return 0;
        }
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let expected = match b {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return 0,
        };
        if tail_len < expected
            && let Err(err) = std::str::from_utf8(&bytes[len - tail_len..])
            && err.valid_up_to() == 0
            && err.error_len().is_none()
        {
            return tail_len;
        }
        return 0;
    }
    0
}

enum ReplyMsg {
    Write(Vec<u8>),
    Flush(std::sync::mpsc::SyncSender<()>),
}

#[derive(Default)]
struct TransportSlot {
    reply_tx: Option<std::sync::mpsc::SyncSender<ReplyMsg>>,
    pending_replies: Vec<Vec<u8>>,
}

impl TransportSlot {
    fn write_or_queue(slot: &Mutex<Self>, bytes: &[u8]) {
        let tx = {
            let mut guard = slot.lock();
            if let Some(tx) = guard.reply_tx.as_ref() {
                Some(tx.clone())
            } else {
                if guard.pending_replies.len() < MAX_PENDING_STARTUP_REPLIES {
                    guard.pending_replies.push(bytes.to_vec());
                }
                None
            }
        };
        if let Some(tx) = tx {
            // Non-blocking try_send prevents PTY reader/UI deadlocks when a child stops reading stdin.
            let _ = tx.try_send(ReplyMsg::Write(bytes.to_vec()));
        }
    }

    fn flush(slot: &Mutex<Self>) {
        let tx = slot.lock().reply_tx.clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(ReplyMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(2));
            }
        }
    }

    fn attach(slot: &Mutex<Self>, transport: Arc<dyn SessionTransport>) {
        let (tx, rx) = std::sync::mpsc::sync_channel::<ReplyMsg>(64);
        let pending = {
            let mut guard = slot.lock();
            guard.reply_tx = Some(tx.clone());
            std::mem::take(&mut guard.pending_replies)
        };
        for reply in pending {
            let _ = tx.try_send(ReplyMsg::Write(reply));
        }
        let _ = std::thread::Builder::new()
            .name("fjord-pty-reply".to_string())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        ReplyMsg::Write(reply) => {
                            if let Err(err) = transport.write(&reply) {
                                debug!("failed to reply to PTY query: {err}");
                                break;
                            }
                        }
                        ReplyMsg::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            });
    }
}

/// Streaming OSC length guard and ignored-APC/SOS/PM SIMD skipper run before `vte::Parser`.
///
/// `vte` in `std` mode grows its internal `osc_raw: Vec<u8>` without bound and scans ignored
/// `APC`/`SOS`/`PM` strings byte-by-byte; this guard tracks active 7-bit `OSC` (`ESC ]`) and
/// `APC`/`SOS`/`PM` (`ESC _` / `ESC X` / `ESC ^`) sequences, skips ignored string bodies with
/// SIMD `memchr`, and aborts oversized OSCs cleanly with `CAN` (`0x18`). Raw 8-bit C1 bytes
/// (`0x9D`/`0x9C`) are deliberately ignored so UTF-8 continuation bytes never trigger false
/// state transitions.
#[derive(Default)]
struct OscLengthGuard {
    in_esc: bool,
    in_osc: bool,
    osc_esc: bool,
    osc_bytes: usize,
    osc_prefix: [u8; 6],
    osc_prefix_len: u8,
    osc_limit: usize,
    dropping_osc: bool,
    in_apc: bool,
    apc_esc: bool,
    in_dcs: bool,
    dcs_esc: bool,
    dcs_prefix_len: u8,
    dcs_prefix: [u8; 2],
    dropping_dcs: bool,
}

#[inline]
fn find_osc_guard_stop(slice: &[u8]) -> usize {
    let stop = memchr::memchr3(0x07, 0x1b, 0x18, slice);
    match stop {
        Some(pos) => memchr::memchr(0x1a, &slice[..pos]).unwrap_or(pos),
        None => memchr::memchr(0x1a, slice).unwrap_or(slice.len()),
    }
}

#[inline]
fn find_apc_guard_stop(slice: &[u8]) -> usize {
    memchr::memchr3(0x1b, 0x18, 0x1a, slice).unwrap_or(slice.len())
}

impl OscLengthGuard {
    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.in_esc || self.in_osc || self.dropping_osc || self.in_apc || self.in_dcs
    }

    #[inline]
    fn start_dcs(&mut self) {
        self.in_dcs = true;
        self.dcs_esc = false;
        self.dcs_prefix_len = 0;
        self.dropping_dcs = false;
    }

    #[inline]
    fn reset_dcs(&mut self) {
        self.in_dcs = false;
        self.dcs_esc = false;
        self.dcs_prefix_len = 0;
        self.dropping_dcs = false;
    }

    #[inline]
    fn reset_osc_tracking(&mut self) {
        self.in_osc = false;
        self.osc_esc = false;
        self.osc_bytes = 0;
        self.osc_prefix_len = 0;
        self.osc_limit = MAX_VTE_TITLE_OSC_BYTES;
        self.dropping_osc = false;
    }

    #[inline]
    fn start_osc(&mut self) {
        self.in_osc = true;
        self.osc_esc = false;
        self.osc_bytes = 0;
        self.osc_prefix_len = 0;
        self.osc_limit = MAX_VTE_TITLE_OSC_BYTES;
        self.dropping_osc = false;
    }

    /// Resolve per-OSC byte budget once the command prefix (`<num>;`) is known.
    /// `OSC 52;` (clipboard) retains the full 128 KiB limit; `OSC 8;` (hyperlinks) allows up to
    /// 4 KiB; `OSC 7/9/99/133/777/1337` are handled exclusively by `ProtocolInterceptor` and
    /// ignored by `alacritty_terminal`, so their bodies abort immediately (`limit = 0`); other
    /// OSCs (window titles, palette queries) are capped at `MAX_VTE_TITLE_OSC_BYTES`.
    fn update_osc_limit_from_prefix(&mut self) {
        let p = &self.osc_prefix[..self.osc_prefix_len as usize];
        if p.starts_with(b"52;") {
            self.osc_limit = MAX_VTE_OSC_BYTES;
        } else if p.starts_with(b"8;") {
            self.osc_limit = MAX_VTE_HYPERLINK_OSC_BYTES;
        } else if p.starts_with(b"1337;")
            || p.starts_with(b"133;")
            || p.starts_with(b"777;")
            || p.starts_with(b"99;")
            || p.starts_with(b"7;")
            || p.starts_with(b"9;")
        {
            self.osc_limit = 0;
        } else {
            self.osc_limit = MAX_VTE_TITLE_OSC_BYTES;
        }
    }

    fn filter<'a>(&mut self, input: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        // Fast path: if not currently inside/after an OSC or APC and input has no ESC, zero work.
        if !self.is_active() && memchr::memchr(0x1b, input).is_none() {
            return input;
        }
        scratch.clear();
        let mut modified = false;
        let mut clean_len = 0usize;
        let mut osc_start_in_out: Option<usize> = None;
        let mut idx = 0usize;

        while idx < input.len() {
            // SIMD fast-skip when in ground state.
            if !self.is_active() {
                let Some(rel) = memchr::memchr(0x1b, &input[idx..]) else {
                    if modified {
                        scratch.extend_from_slice(&input[idx..]);
                    }
                    break;
                };
                if rel > 0 {
                    if modified {
                        scratch.extend_from_slice(&input[idx..idx + rel]);
                    } else {
                        clean_len = idx + rel;
                    }
                    idx += rel;
                }
                // Consume ESC byte.
                self.in_esc = true;
                if modified {
                    scratch.push(0x1b);
                } else {
                    clean_len = idx + 1;
                }
                idx += 1;
                continue;
            }

            // SIMD fast-skip inside dropped OSC payload.
            if self.dropping_osc && !self.osc_esc {
                if !modified {
                    scratch.extend_from_slice(&input[..clean_len]);
                    modified = true;
                }
                let stop = find_osc_guard_stop(&input[idx..]);
                idx += stop;
                if idx >= input.len() {
                    break;
                }
            }

            // SIMD fast-skip inside ignored APC/SOS/PM payload (`vte` already entered `SosPmApcString`).
            if self.in_apc && !self.apc_esc {
                let stop = find_apc_guard_stop(&input[idx..]);
                if stop > 0 {
                    if !modified {
                        scratch.extend_from_slice(&input[..clean_len]);
                        modified = true;
                    }
                    idx += stop;
                    if idx >= input.len() {
                        break;
                    }
                }
            }

            // SIMD fast-skip inside ignored non-DECRQSS DCS payload (`vte` already entered DCS state).
            if self.in_dcs && self.dropping_dcs && !self.dcs_esc {
                let stop = find_apc_guard_stop(&input[idx..]);
                if stop > 0 {
                    if !modified {
                        scratch.extend_from_slice(&input[..clean_len]);
                        modified = true;
                    }
                    idx += stop;
                    if idx >= input.len() {
                        break;
                    }
                }
            }

            // SIMD bulk-advance inside active OSC payload (once prefix is classified).
            if self.in_osc && !self.dropping_osc && !self.osc_esc && self.osc_prefix_len >= 6 {
                let stop = find_osc_guard_stop(&input[idx..]);
                if stop > 0 {
                    let remaining = self.osc_limit.saturating_sub(self.osc_bytes);
                    if stop <= remaining {
                        self.osc_bytes += stop;
                        if modified {
                            scratch.extend_from_slice(&input[idx..idx + stop]);
                        } else {
                            clean_len = idx + stop;
                        }
                        idx += stop;
                        if idx >= input.len() {
                            break;
                        }
                    } else {
                        // Oversized OSC: if it started in this chunk, roll back the entire `ESC ]`
                        // so `vte` does zero work; otherwise emit `CAN` (0x18) to abort open OSC.
                        if let Some(mark) = osc_start_in_out.take() {
                            if !modified {
                                scratch.extend_from_slice(&input[..mark]);
                                modified = true;
                            } else {
                                scratch.truncate(mark);
                            }
                        } else {
                            if !modified {
                                scratch.extend_from_slice(&input[..idx + remaining]);
                                modified = true;
                            } else if remaining > 0 {
                                scratch.extend_from_slice(&input[idx..idx + remaining]);
                            }
                            scratch.push(0x18);
                        }
                        self.dropping_osc = true;
                        self.osc_esc = false;
                        idx += stop;
                        if idx >= input.len() {
                            break;
                        }
                        continue;
                    }
                }
            }

            let b = input[idx];
            idx += 1;

            if self.in_dcs {
                if self.dcs_esc {
                    self.dcs_esc = false;
                    if b == b'\\' {
                        self.reset_dcs();
                        if modified {
                            scratch.push(0x1b);
                            scratch.push(b'\\');
                        } else {
                            clean_len = idx;
                        }
                    } else if b == 0x1b {
                        self.dcs_esc = true;
                    } else {
                        self.reset_dcs();
                        if modified {
                            scratch.push(0x1b);
                            scratch.push(b);
                        } else {
                            clean_len = idx;
                        }
                        if b == b']' {
                            let out_len = if modified { scratch.len() } else { clean_len };
                            osc_start_in_out = Some(out_len.saturating_sub(2));
                            self.start_osc();
                        } else if b == b'_' || b == b'^' || b == b'X' {
                            self.in_apc = true;
                            self.apc_esc = false;
                        } else if b == b'P' {
                            self.start_dcs();
                        }
                    }
                } else if b == 0x1b {
                    self.dcs_esc = true;
                } else if b == 0x18 || b == 0x1a {
                    self.reset_dcs();
                    if modified {
                        scratch.push(b);
                    } else {
                        clean_len = idx;
                    }
                } else if !self.dropping_dcs {
                    if (self.dcs_prefix_len as usize) < 2 {
                        self.dcs_prefix[self.dcs_prefix_len as usize] = b;
                        self.dcs_prefix_len += 1;
                        if self.dcs_prefix_len == 2 && self.dcs_prefix != *b"$q" {
                            // Not a `DECRQSS` (`DCS $ q`) query: `alacritty_terminal` ignores all
                            // DCS payloads, so SIMD-skip the remaining bytes before `vte`.
                            self.dropping_dcs = true;
                            if !modified {
                                scratch.extend_from_slice(&input[..clean_len]);
                                modified = true;
                            }
                            continue;
                        }
                    }
                    if modified {
                        scratch.push(b);
                    } else {
                        clean_len = idx;
                    }
                }
                continue;
            }

            if self.in_apc {
                if self.apc_esc {
                    self.apc_esc = false;
                    if b == b'\\' {
                        self.in_apc = false;
                        if modified {
                            scratch.push(0x1b);
                            scratch.push(b'\\');
                        } else {
                            clean_len = idx;
                        }
                    } else if b == 0x1b {
                        self.apc_esc = true;
                    } else {
                        self.in_apc = false;
                        if modified {
                            scratch.push(0x1b);
                            scratch.push(b);
                        } else {
                            clean_len = idx;
                        }
                        if b == b']' {
                            let out_len = if modified { scratch.len() } else { clean_len };
                            osc_start_in_out = Some(out_len.saturating_sub(2));
                            self.start_osc();
                        } else if b == b'_' || b == b'^' || b == b'X' {
                            self.in_apc = true;
                        } else if b == b'P' {
                            self.start_dcs();
                        }
                    }
                } else if b == 0x1b {
                    self.apc_esc = true;
                } else if b == 0x18 || b == 0x1a {
                    self.in_apc = false;
                    if modified {
                        scratch.push(b);
                    } else {
                        clean_len = idx;
                    }
                }
                continue;
            }

            if self.dropping_osc {
                if !modified {
                    scratch.extend_from_slice(&input[..clean_len]);
                    modified = true;
                }
                if self.osc_esc {
                    self.osc_esc = false;
                    if b == b'\\' {
                        self.reset_osc_tracking();
                    } else if b == 0x1b {
                        self.osc_esc = true;
                    } else if b == b']' {
                        // A fresh `ESC ]` terminates the dropped OSC and begins a new one.
                        osc_start_in_out = Some(scratch.len());
                        self.start_osc();
                        scratch.push(0x1b);
                        scratch.push(b);
                    } else if b == b'_' || b == b'^' || b == b'X' {
                        self.reset_osc_tracking();
                        self.in_apc = true;
                        self.apc_esc = false;
                        scratch.push(0x1b);
                        scratch.push(b);
                    } else if b == b'P' {
                        self.reset_osc_tracking();
                        self.start_dcs();
                        scratch.push(0x1b);
                        scratch.push(b);
                    } else {
                        // Mirror `vte::Parser`: any `ESC <non-\>` exits OSC and dispatches the
                        // new escape sequence so malformed unterminated oversized OSCs cannot
                        // swallow subsequent terminal output indefinitely.
                        self.reset_osc_tracking();
                        scratch.push(0x1b);
                        scratch.push(b);
                    }
                } else if b == 0x07 || b == 0x18 || b == 0x1a {
                    self.reset_osc_tracking();
                } else if b == 0x1b {
                    self.osc_esc = true;
                }
                continue;
            }

            if self.in_osc {
                if self.osc_esc {
                    self.osc_esc = false;
                    if b == b'\\' {
                        osc_start_in_out = None;
                        self.reset_osc_tracking();
                    } else if b == 0x1b {
                        self.osc_esc = true;
                    } else if b == b']' {
                        // A new `ESC ]` starts a fresh OSC sequence cleanly.
                        let out_len = if modified { scratch.len() } else { clean_len };
                        osc_start_in_out = Some(out_len.saturating_sub(1));
                        self.start_osc();
                    } else if b == b'_' || b == b'^' || b == b'X' {
                        osc_start_in_out = None;
                        self.reset_osc_tracking();
                        self.in_apc = true;
                        self.apc_esc = false;
                    } else if b == b'P' {
                        osc_start_in_out = None;
                        self.reset_osc_tracking();
                        self.start_dcs();
                    } else {
                        // In `vte::Parser`, any `ESC <non-\>` exits OSC and dispatches the new
                        // escape sequence; mirror that here so malformed unterminated OSCs never
                        // keep `OscLengthGuard` desynchronized into normal terminal output.
                        osc_start_in_out = None;
                        self.reset_osc_tracking();
                    }
                } else if b == 0x07 || b == 0x18 || b == 0x1a {
                    osc_start_in_out = None;
                    self.reset_osc_tracking();
                } else if b == 0x1b {
                    self.osc_esc = true;
                } else {
                    if (self.osc_prefix_len as usize) < self.osc_prefix.len() {
                        self.osc_prefix[self.osc_prefix_len as usize] = b;
                        self.osc_prefix_len += 1;
                        if b == b';' || (self.osc_prefix_len as usize) == self.osc_prefix.len() {
                            self.update_osc_limit_from_prefix();
                            if self.osc_limit == 0 {
                                // Ignored OSC handled by `ProtocolInterceptor`: roll back or abort.
                                if let Some(mark) = osc_start_in_out.take() {
                                    if !modified {
                                        scratch.extend_from_slice(&input[..mark]);
                                        modified = true;
                                    } else {
                                        scratch.truncate(mark);
                                    }
                                } else {
                                    if !modified {
                                        scratch.extend_from_slice(&input[..idx - 1]);
                                        modified = true;
                                    }
                                    scratch.push(0x18);
                                }
                                self.dropping_osc = true;
                                self.osc_esc = false;
                                continue;
                            }
                            self.osc_prefix_len = self.osc_prefix.len() as u8;
                        }
                    }
                    self.osc_bytes = self.osc_bytes.saturating_add(1);
                    if self.osc_bytes > self.osc_limit {
                        if let Some(mark) = osc_start_in_out.take() {
                            if !modified {
                                scratch.extend_from_slice(&input[..mark]);
                                modified = true;
                            } else {
                                scratch.truncate(mark);
                            }
                        } else {
                            if !modified {
                                scratch.extend_from_slice(&input[..idx - 1]);
                                modified = true;
                            }
                            // Inject CAN (0x18) so vte::Parser immediately exits OSC state and clears osc_raw.
                            scratch.push(0x18);
                        }
                        self.dropping_osc = true;
                        self.osc_esc = false;
                        continue;
                    }
                }
            } else if self.in_esc {
                self.in_esc = false;
                if b == b']' {
                    let out_len = if modified { scratch.len() } else { clean_len };
                    osc_start_in_out = Some(out_len.saturating_sub(1));
                    self.start_osc();
                } else if b == b'_' || b == b'^' || b == b'X' {
                    self.in_apc = true;
                    self.apc_esc = false;
                } else if b == b'P' {
                    self.start_dcs();
                } else if b == 0x1b {
                    self.in_esc = true;
                }
            } else if b == 0x1b {
                self.in_esc = true;
            }

            if modified {
                scratch.push(b);
            } else {
                clean_len = idx;
            }
        }

        if modified {
            scratch.as_slice()
        } else {
            input
        }
    }
}

fn is_intercepted_decrqm_reply(text: &str) -> bool {
    text.starts_with("\x1b[?5;")
        || text.starts_with("\x1b[?69;")
        || text.starts_with("\x1b[?80;")
        || text.starts_with("\x1b[?8452;")
        || text.starts_with("\x1b[?2026;")
        || text.starts_with("\x1b[?2027;")
        || text.starts_with("\x1b[?2031;")
        || text.starts_with("\x1b[?2048;")
}

struct EventProxy {
    on_event: Arc<dyn Fn(TerminalEvent) + Send + Sync>,
    pending_replies: Arc<Mutex<Vec<Vec<u8>>>>,
    palette: Arc<Mutex<TerminalPalette>>,
    dynamic_colors: Arc<Mutex<Colors>>,
    size: Arc<Mutex<SessionSize>>,
}

impl EventProxy {
    fn queue_reply(&self, bytes: &[u8]) {
        if bytes.len() > MAX_PTY_WRITE_REPLY_BYTES {
            return;
        }
        let mut guard = self.pending_replies.lock();
        if guard.len() < MAX_REPLIES_PER_CHUNK {
            guard.push(bytes.to_vec());
        }
    }
}

impl EventListener for EventProxy {
    fn send_event(&self, event: Event) {
        match event {
            // Output wakeups are dispatched authoritatively by `on_output` after protocol
            // sync/DECTCEM coalescing so `Event::Wakeup` cannot bypass `DEC 2026` or `CSI ? 25 l`.
            Event::Wakeup => {}
            Event::Title(title) => (self.on_event)(TerminalEvent::Title(title)),
            Event::ResetTitle => (self.on_event)(TerminalEvent::ResetTitle),
            Event::ClipboardStore(clip_type, text) => {
                // Only honor primary clipboard (`OSC 52;c;`), strip NULs, and enforce size cap.
                if clip_type == alacritty_terminal::term::ClipboardType::Clipboard
                    && text.len() <= MAX_OSC52_CLIPBOARD_BYTES
                {
                    let clean = text.replace('\0', "");
                    (self.on_event)(TerminalEvent::ClipboardStore(clean));
                } else if text.len() > MAX_OSC52_CLIPBOARD_BYTES {
                    warn!(
                        len = text.len(),
                        "dropping oversized OSC 52 clipboard write (limit {MAX_OSC52_CLIPBOARD_BYTES} bytes)"
                    );
                }
            }
            Event::Bell => (self.on_event)(TerminalEvent::Bell),
            Event::PtyWrite(text) => {
                // Suppress alacritty_terminal's stale DECRQM responses for modes Fjord handles.
                if is_intercepted_decrqm_reply(&text) {
                    return;
                }
                // Upgrade Primary Device Attributes (`DA1`) to advertise VT220 (62), DEC Sixel
                // graphics (4), and ANSI color (22) capabilities.
                if text == "\x1b[?6c" {
                    self.queue_reply(b"\x1b[?62;4;22c");
                    return;
                }
                if text.len() > MAX_PTY_WRITE_REPLY_BYTES {
                    warn!(
                        len = text.len(),
                        "dropping oversized terminal PTY query response"
                    );
                } else {
                    self.queue_reply(text.as_bytes());
                }
            }
            Event::ColorRequest(index, formatter) => {
                let rgb = self.dynamic_colors.lock()[index]
                    .unwrap_or_else(|| self.palette.lock().color_for_index(index).to_vte_rgb());
                let response = formatter(rgb);
                self.queue_reply(response.as_bytes());
            }
            Event::TextAreaSizeRequest(formatter) => {
                let sz = *self.size.lock();
                let cols = sz.cols.max(1);
                let rows = sz.rows.max(1);
                let cell_width = (sz.pixel_width / cols).max(1);
                let cell_height = (sz.pixel_height / rows).max(1);
                let response = formatter(WindowSize {
                    num_lines: rows,
                    num_cols: cols,
                    cell_width,
                    cell_height,
                });
                self.queue_reply(response.as_bytes());
            }
            Event::MouseCursorDirty
            | Event::CursorBlinkingChange
            | Event::ClipboardLoad(_, _)
            | Event::Exit
            | Event::ChildExit(_) => {}
        }
    }
}

type OutputCallback = Box<dyn FnMut(&[u8]) + Send + 'static>;
type ExitCallback = Box<dyn FnOnce(SessionExit) + Send + 'static>;
type SpawnedTransport = (Arc<dyn SessionTransport>, String);

const MAX_PROMPT_MARKS: usize = 512;
const CHUNKED_PASTE_THRESHOLD: usize = 4096;
const CHUNKED_PASTE_SIZE: usize = 2048;
const CHUNKED_PASTE_DELAY_MS: u64 = 2;

/// Smart semantic selection delimiters: keep `-`, `_`, `.`, `/`, `~`, `:`, `@` part of words so
/// double-clicking selects hostnames (`prod-eu-01`), paths (`src/main.rs`), and `user@host:port`.
const SMART_SEMANTIC_ESCAPE_CHARS: &str = ",│`|\"' ()[]{}<>\t;=+*?!#$%^&\\";
/// Standard semantic selection delimiters (alphanumeric + `_`).
const STANDARD_SEMANTIC_ESCAPE_CHARS: &str = ",│`|:\"' ()[]{}<>\t;=+*?!#$%^&\\-./~@";

fn semantic_escape_chars_for_mode(mode: &str) -> &'static str {
    if mode.eq_ignore_ascii_case("standard") {
        STANDARD_SEMANTIC_ESCAPE_CHARS
    } else {
        SMART_SEMANTIC_ESCAPE_CHARS
    }
}

#[derive(Debug, Clone, Copy)]
struct CommandRange {
    /// Grid line where `OSC 133;C` was observed (adjusted for scrollback).
    start_line: i32,
    /// True when `OSC 133;C` arrived on the same line as `OSC 133;A` (shell emitted `C` before `\r\n`).
    starts_on_prompt_line: bool,
    end_line: Option<i32>,
}

#[derive(Clone)]
struct IoPipelineState {
    term: Arc<Mutex<Term<EventProxy>>>,
    on_event: Arc<dyn Fn(TerminalEvent) + Send + Sync>,
    generation: Arc<AtomicU64>,
    wakeup_pending: Arc<AtomicBool>,
    deferred_wakeup_pending: Arc<AtomicBool>,
    deferred_until: Arc<Mutex<Option<std::time::Instant>>>,
    transport_slot: Arc<Mutex<TransportSlot>>,
    current_working_dir: Arc<Mutex<Option<PathBuf>>>,
    prompt_marks: Arc<Mutex<VecDeque<i32>>>,
    command_ranges: Arc<Mutex<VecDeque<CommandRange>>>,
    command_running: Arc<AtomicBool>,
    color_scheme_reporting: Arc<AtomicBool>,
    is_dark_theme: Arc<AtomicBool>,
    in_band_resize_reporting: Arc<AtomicBool>,
    reverse_video: Arc<AtomicBool>,
    modify_other_keys: Arc<AtomicU8>,
    file_drop_policy: Arc<Mutex<FileDropPolicy>>,
    line_attrs: Arc<Mutex<HashMap<i32, LineWidthAttr>>>,
    graphics: Arc<Mutex<graphics::GraphicsStore>>,
    session_logger: Arc<Mutex<Option<session_extras::SessionLogger>>>,
    triggers: Arc<Mutex<session_extras::TriggerEngine>>,
    size: Arc<Mutex<SessionSize>>,
    palette: Arc<Mutex<TerminalPalette>>,
    dynamic_colors: Arc<Mutex<Colors>>,
    resize_gen: Arc<AtomicU64>,
    last_resize_at: Arc<Mutex<Option<std::time::Instant>>>,
    pending_chunk_replies: Arc<Mutex<Vec<Vec<u8>>>>,
    exited: Arc<AtomicBool>,
    session_gen: Arc<AtomicU64>,
    allow_local_cwd: bool,
}

type ConnectedCallback = Box<dyn FnOnce() + Send + 'static>;

/// Active terminal emulator instance paired with a transport (local PTY or SSH).
pub struct Terminal {
    term: Arc<Mutex<Term<EventProxy>>>,
    transport: Arc<Mutex<Arc<dyn SessionTransport>>>,
    io_state: IoPipelineState,
    paste_write_lock: Arc<Mutex<()>>,
    palette: Arc<Mutex<TerminalPalette>>,
    size: Arc<Mutex<SessionSize>>,
    resize_gen: Arc<AtomicU64>,
    last_resize_at: Arc<Mutex<Option<std::time::Instant>>>,
    scrollback_lines: Mutex<usize>,
    cursor_shape: Mutex<CursorShape>,
    minimum_contrast: Mutex<f32>,
    semantic_escape_chars: Mutex<String>,
    current_working_dir: Arc<Mutex<Option<PathBuf>>>,
    initial_working_dir: Option<PathBuf>,
    prompt_marks: Arc<Mutex<VecDeque<i32>>>,
    command_ranges: Arc<Mutex<VecDeque<CommandRange>>>,
    command_running: Arc<AtomicBool>,
    color_scheme_reporting: Arc<AtomicBool>,
    is_dark_theme: Arc<AtomicBool>,
    in_band_resize_reporting: Arc<AtomicBool>,
    reverse_video: Arc<AtomicBool>,
    modify_other_keys: Arc<AtomicU8>,
    file_drop_policy: Arc<Mutex<FileDropPolicy>>,
    line_attrs: Arc<Mutex<HashMap<i32, LineWidthAttr>>>,
    graphics: Arc<Mutex<graphics::GraphicsStore>>,
    session_logger: Arc<Mutex<Option<session_extras::SessionLogger>>>,
    triggers: Arc<Mutex<session_extras::TriggerEngine>>,
    exited: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    wakeup_pending: Arc<AtomicBool>,
    deferred_wakeup_pending: Arc<AtomicBool>,
    deferred_until: Arc<Mutex<Option<std::time::Instant>>>,
    default_label: String,
    on_event: Arc<dyn Fn(TerminalEvent) + Send + Sync>,
}

type HeadlessOutputSlot = Arc<Mutex<Option<OutputCallback>>>;

/// In-memory headless transport handle paired with [`Terminal::spawn_headless`].
///
/// Feeds raw byte streams directly through Fjord's production VTE/ECMA-48/OSC/graphics pipeline
/// and captures every reply written back to the transport (such as `DECRQSS`, `DECRQM`,
/// `OSC 10/11/12`, `DEC 2048` resize reports, and Kitty graphics responses).
pub struct HeadlessTransportHandle {
    on_output: HeadlessOutputSlot,
    transport_slot: Arc<Mutex<TransportSlot>>,
    replies: Arc<Mutex<Vec<u8>>>,
    last_resize: Arc<Mutex<Option<SessionSize>>>,
    closed: Arc<AtomicBool>,
}

impl HeadlessTransportHandle {
    /// Feed a chunk of bytes into the terminal as if received from a PTY or SSH channel.
    pub fn feed(&self, bytes: &[u8]) {
        if let Some(cb) = self.on_output.lock().as_mut() {
            cb(bytes);
        }
    }

    /// Feed `bytes` split into slices of at most `chunk_len` bytes to stress state-machine
    /// transitions across arbitrary PTY/TCP read boundaries.
    pub fn feed_chunked(&self, bytes: &[u8], chunk_len: usize) {
        let step = chunk_len.max(1);
        for chunk in bytes.chunks(step) {
            self.feed(chunk);
        }
    }

    /// Synchronously flush the reply writer thread and return all reply bytes written back
    /// by the terminal since the last call.
    pub fn take_replies(&self) -> Vec<u8> {
        TransportSlot::flush(&self.transport_slot);
        std::mem::take(&mut *self.replies.lock())
    }

    /// Drain and return replies as lossy UTF-8 string.
    pub fn take_replies_lossy(&self) -> String {
        String::from_utf8_lossy(&self.take_replies()).into_owned()
    }

    /// Return the most recent `SessionSize` sent to the transport via `resize()`.
    pub fn last_resize(&self) -> Option<SessionSize> {
        *self.last_resize.lock()
    }

    /// Return `true` after `Terminal::close()` has been called.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct HeadlessSessionTransport {
    replies: Arc<Mutex<Vec<u8>>>,
    last_resize: Arc<Mutex<Option<SessionSize>>>,
    closed: Arc<AtomicBool>,
}

impl SessionTransport for HeadlessSessionTransport {
    fn write(&self, data: &[u8]) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SessionError::Closed);
        }
        self.replies.lock().extend_from_slice(data);
        Ok(())
    }

    fn resize(&self, size: SessionSize) -> Result<(), SessionError> {
        *self.last_resize.lock() = Some(size);
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn label(&self) -> String {
        "headless".to_string()
    }
}

impl Terminal {
    /// Spawn an in-memory headless terminal backed by [`HeadlessTransportHandle`].
    ///
    /// Exercises the exact same parser, protocol interceptor, conformance state machine,
    /// grapheme handler, graphics store, and snapshot builder as live PTY/SSH sessions.
    pub fn spawn_headless<F>(
        size: SessionSize,
        allow_local_cwd: bool,
        on_event: F,
    ) -> (Self, HeadlessTransportHandle)
    where
        F: Fn(TerminalEvent) + Send + Sync + 'static,
    {
        let on_output_slot: HeadlessOutputSlot = Arc::new(Mutex::new(None));
        let replies = Arc::new(Mutex::new(Vec::new()));
        let last_resize = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));

        let slot_for_spawn = Arc::clone(&on_output_slot);
        let replies_for_transport = Arc::clone(&replies);
        let resize_for_transport = Arc::clone(&last_resize);
        let closed_for_transport = Arc::clone(&closed);

        let term = Self::spawn_with_options(
            size,
            None,
            allow_local_cwd,
            on_event,
            move |on_output, _on_connected, _on_exit| {
                *slot_for_spawn.lock() = Some(on_output);
                let transport: Arc<dyn SessionTransport> = Arc::new(HeadlessSessionTransport {
                    replies: replies_for_transport,
                    last_resize: resize_for_transport,
                    closed: closed_for_transport,
                });
                Ok((transport, "headless".to_string()))
            },
        )
        .expect("headless transport spawn is infallible");

        let transport_slot = Arc::clone(&term.io_state.transport_slot);
        let handle = HeadlessTransportHandle {
            on_output: on_output_slot,
            transport_slot,
            replies,
            last_resize,
            closed,
        };
        (term, handle)
    }

    /// Spawn a new local PTY terminal session.
    pub fn spawn_local<F>(config: LocalPtyConfig, on_event: F) -> Result<Self, SessionError>
    where
        F: Fn(TerminalEvent) + Send + Sync + 'static,
    {
        let initial_size = config.size;
        let initial_cwd = config.cwd.clone();
        Self::spawn_with(
            initial_size,
            initial_cwd,
            on_event,
            move |on_output, _on_connected, on_exit| {
                let session = LocalPtySession::spawn(config, on_output, on_exit)?;
                let label = session.label();
                Ok((session as Arc<dyn SessionTransport>, label))
            },
        )
    }

    /// Spawn a new native Rust SSH terminal session (with 1Password / SSH agent support).
    pub fn spawn_ssh<F>(config: SshConfig, on_event: F) -> Result<Self, SessionError>
    where
        F: Fn(TerminalEvent) + Send + Sync + 'static,
    {
        let initial_size = config.size;
        Self::spawn_with_options(
            initial_size,
            None,
            false,
            on_event,
            move |on_output, on_connected, on_exit| {
                let session =
                    SshSession::spawn_with_hooks(config, false, on_output, on_connected, on_exit)?;
                let label = session.label();
                Ok((session as Arc<dyn SessionTransport>, label))
            },
        )
    }

    /// Reconnect an SSH session in-place on the same `Terminal`, preserving all screen contents,
    /// scrollback history, session logging, and pane identity.
    pub fn reconnect_ssh(
        &self,
        mut config: SshConfig,
        quiet_connecting: bool,
    ) -> Result<(), SessionError> {
        config.size = self.size();
        let next_gen = self.io_state.session_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let old_transport = Arc::clone(&*self.transport.lock());
        old_transport.close();

        self.exited.store(false, Ordering::SeqCst);
        self.command_running.store(false, Ordering::Release);
        self.reverse_video.store(false, Ordering::Release);
        self.modify_other_keys.store(0, Ordering::Release);
        self.io_state.pending_chunk_replies.lock().clear();

        if let Some(logger) = self.session_logger.lock().as_mut() {
            logger.write_marker(&format!(
                "Reconnecting SSH session ({})",
                config.display_target()
            ));
        }

        // Exit any stale alternate screen, mouse reporting, focus/bracketed-paste, or extended
        // keyboard modes left active when the remote session dropped.
        {
            let mut locked = self.term.lock();
            let mode = *locked.mode();
            if mode.contains(TermMode::ALT_SCREEN) {
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::SwapScreenAndSetRestoreCursor,
                ));
            }
            if mode.intersects(TermMode::MOUSE_MODE | TermMode::SGR_MOUSE | TermMode::UTF8_MOUSE) {
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::ReportMouseClicks,
                ));
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::ReportCellMouseMotion,
                ));
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::ReportAllMouseMotion,
                ));
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::SgrMouse,
                ));
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::Utf8Mouse,
                ));
            }
            if mode.contains(TermMode::BRACKETED_PASTE) {
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::BracketedPaste,
                ));
            }
            if mode.contains(TermMode::FOCUS_IN_OUT) {
                locked.unset_private_mode(ansi::PrivateMode::Named(
                    ansi::NamedPrivateMode::ReportFocusInOut,
                ));
            }
            locked.pop_keyboard_modes(u16::MAX);
            locked.scroll_display(Scroll::Bottom);
        }

        let (on_output, on_connected, on_exit) = self.io_state.build_callbacks(next_gen);
        let session =
            SshSession::spawn_with_hooks(config, quiet_connecting, on_output, on_connected, on_exit)?;
        let new_transport: Arc<dyn SessionTransport> = session;
        *self.transport.lock() = Arc::clone(&new_transport);
        TransportSlot::attach(&self.io_state.transport_slot, new_transport);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
        Ok(())
    }

    fn current_transport(&self) -> Arc<dyn SessionTransport> {
        Arc::clone(&*self.transport.lock())
    }

    fn spawn_with<F, S>(
        raw_size: SessionSize,
        initial_working_dir: Option<PathBuf>,
        on_event: F,
        spawn_transport: S,
    ) -> Result<Self, SessionError>
    where
        F: Fn(TerminalEvent) + Send + Sync + 'static,
        S: FnOnce(OutputCallback, ConnectedCallback, ExitCallback) -> Result<SpawnedTransport, SessionError>,
    {
        Self::spawn_with_options(raw_size, initial_working_dir, true, on_event, spawn_transport)
    }

    fn spawn_with_options<F, S>(
        raw_size: SessionSize,
        initial_working_dir: Option<PathBuf>,
        allow_local_cwd: bool,
        on_event: F,
        spawn_transport: S,
    ) -> Result<Self, SessionError>
    where
        F: Fn(TerminalEvent) + Send + Sync + 'static,
        S: FnOnce(OutputCallback, ConnectedCallback, ExitCallback) -> Result<SpawnedTransport, SessionError>,
    {
        let initial_size = SessionSize::with_pixels(
            raw_size.cols.max(2),
            raw_size.rows.max(1),
            raw_size.pixel_width,
            raw_size.pixel_height,
        );

        let on_event: Arc<dyn Fn(TerminalEvent) + Send + Sync> = Arc::new(on_event);
        let transport_slot = Arc::new(Mutex::new(TransportSlot::default()));
        let palette = Arc::new(Mutex::new(TerminalPalette::default()));
        let size = Arc::new(Mutex::new(initial_size));
        let current_working_dir: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let prompt_marks: Arc<Mutex<VecDeque<i32>>> = Arc::new(Mutex::new(VecDeque::new()));
        let command_ranges: Arc<Mutex<VecDeque<CommandRange>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let command_running = Arc::new(AtomicBool::new(false));
        let color_scheme_reporting = Arc::new(AtomicBool::new(false));
        let is_dark_theme = Arc::new(AtomicBool::new(true));
        let in_band_resize_reporting = Arc::new(AtomicBool::new(false));
        let reverse_video = Arc::new(AtomicBool::new(false));
        let modify_other_keys = Arc::new(AtomicU8::new(0));
        let file_drop_policy = Arc::new(Mutex::new(FileDropPolicy::Disabled));
        let line_attrs = Arc::new(Mutex::new(HashMap::new()));
        let graphics = Arc::new(Mutex::new(graphics::GraphicsStore::new()));
        let session_logger: Arc<Mutex<Option<session_extras::SessionLogger>>> =
            Arc::new(Mutex::new(None));
        let triggers = Arc::new(Mutex::new(session_extras::TriggerEngine::default()));

        let pending_chunk_replies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let dynamic_colors = Arc::new(Mutex::new(Colors::default()));
        let resize_gen = Arc::new(AtomicU64::new(0));
        let last_resize_at = Arc::new(Mutex::new(None));
        let proxy = EventProxy {
            on_event: Arc::clone(&on_event),
            pending_replies: Arc::clone(&pending_chunk_replies),
            palette: Arc::clone(&palette),
            dynamic_colors: Arc::clone(&dynamic_colors),
            size: Arc::clone(&size),
        };

        let dims = TermDimensions {
            columns: initial_size.cols as usize,
            screen_lines: initial_size.rows as usize,
        };

        let term_config = TermConfig {
            scrolling_history: 10_000,
            semantic_escape_chars: SMART_SEMANTIC_ESCAPE_CHARS.to_string(),
            kitty_keyboard: true,
            ..TermConfig::default()
        };
        let term = Arc::new(Mutex::new(Term::new(term_config, &dims, proxy)));
        let exited = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let session_gen = Arc::new(AtomicU64::new(1));
        let wakeup_pending = Arc::new(AtomicBool::new(false));
        let deferred_wakeup_pending = Arc::new(AtomicBool::new(false));
        let deferred_until: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));

        let io_state = IoPipelineState {
            term: Arc::clone(&term),
            on_event: Arc::clone(&on_event),
            generation: Arc::clone(&generation),
            wakeup_pending: Arc::clone(&wakeup_pending),
            deferred_wakeup_pending: Arc::clone(&deferred_wakeup_pending),
            deferred_until: Arc::clone(&deferred_until),
            transport_slot: Arc::clone(&transport_slot),
            current_working_dir: Arc::clone(&current_working_dir),
            prompt_marks: Arc::clone(&prompt_marks),
            command_ranges: Arc::clone(&command_ranges),
            command_running: Arc::clone(&command_running),
            color_scheme_reporting: Arc::clone(&color_scheme_reporting),
            is_dark_theme: Arc::clone(&is_dark_theme),
            in_band_resize_reporting: Arc::clone(&in_band_resize_reporting),
            reverse_video: Arc::clone(&reverse_video),
            modify_other_keys: Arc::clone(&modify_other_keys),
            file_drop_policy: Arc::clone(&file_drop_policy),
            line_attrs: Arc::clone(&line_attrs),
            graphics: Arc::clone(&graphics),
            session_logger: Arc::clone(&session_logger),
            triggers: Arc::clone(&triggers),
            size: Arc::clone(&size),
            palette: Arc::clone(&palette),
            dynamic_colors,
            resize_gen: Arc::clone(&resize_gen),
            last_resize_at: Arc::clone(&last_resize_at),
            pending_chunk_replies,
            exited: Arc::clone(&exited),
            session_gen,
            allow_local_cwd,
        };

        let (on_output, on_connected, on_exit) = io_state.build_callbacks(1);
        let (transport, default_label) = spawn_transport(on_output, on_connected, on_exit)?;
        TransportSlot::attach(&transport_slot, Arc::clone(&transport));

        Ok(Self {
            term,
            transport: Arc::new(Mutex::new(transport)),
            io_state,
            paste_write_lock: Arc::new(Mutex::new(())),
            palette,
            size,
            resize_gen,
            last_resize_at,
            scrollback_lines: Mutex::new(10_000),
            cursor_shape: Mutex::new(CursorShape::Block),
            minimum_contrast: Mutex::new(3.0),
            semantic_escape_chars: Mutex::new(SMART_SEMANTIC_ESCAPE_CHARS.to_string()),
            current_working_dir,
            initial_working_dir,
            prompt_marks,
            command_ranges,
            command_running,
            color_scheme_reporting,
            is_dark_theme,
            in_band_resize_reporting,
            reverse_video,
            modify_other_keys,
            file_drop_policy,
            line_attrs,
            graphics,
            session_logger,
            triggers,
            exited,
            generation,
            wakeup_pending,
            deferred_wakeup_pending,
            deferred_until,
            default_label,
            on_event,
        })
    }
}

impl IoPipelineState {
    fn build_callbacks(
        &self,
        expected_gen: u64,
    ) -> (OutputCallback, ConnectedCallback, ExitCallback) {
        let reader_term = Arc::clone(&self.term);
        let reader_on_event = Arc::clone(&self.on_event);
        let reader_gen = Arc::clone(&self.generation);
        let reader_wakeup = Arc::clone(&self.wakeup_pending);
        let reader_deferred = Arc::clone(&self.deferred_wakeup_pending);
        let reader_deferred_until = Arc::clone(&self.deferred_until);
        let reader_transport = Arc::clone(&self.transport_slot);
        let reader_cwd = Arc::clone(&self.current_working_dir);
        let reader_prompts = Arc::clone(&self.prompt_marks);
        let reader_cmd_ranges = Arc::clone(&self.command_ranges);
        let reader_cmd_running = Arc::clone(&self.command_running);
        let reader_graphics = Arc::clone(&self.graphics);
        let reader_logger = Arc::clone(&self.session_logger);
        let reader_triggers = Arc::clone(&self.triggers);
        let reader_size = Arc::clone(&self.size);
        let reader_palette = Arc::clone(&self.palette);
        let reader_dynamic_colors = Arc::clone(&self.dynamic_colors);
        let reader_modify_other_keys = Arc::clone(&self.modify_other_keys);
        let reader_file_drop_policy = Arc::clone(&self.file_drop_policy);
        let reader_line_attrs = Arc::clone(&self.line_attrs);
        let reader_resize_gen = Arc::clone(&self.resize_gen);
        let reader_last_resize_at = Arc::clone(&self.last_resize_at);
        let reader_proxy_replies = Arc::clone(&self.pending_chunk_replies);
        let reader_session_gen = Arc::clone(&self.session_gen);
        let mut parser: ansi::Processor = ansi::Processor::new();
        let mut grapheme_state = grapheme::GraphemeState::new();
        let mut ext_state = conformance::InlineExtState::new();
        let mut osc_guard = OscLengthGuard::default();
        let mut osc_scratch = Vec::new();
        let mut utf8_assembler = Utf8ChunkAssembler::default();
        let mut utf8_scratch = Vec::new();
        let mut trigger_events = Vec::new();
        let mut had_line_attrs = false;
        let mut interceptor = protocol::ProtocolInterceptor::with_local_cwd(
            Arc::clone(&self.color_scheme_reporting),
            Arc::clone(&self.is_dark_theme),
            Arc::clone(&self.in_band_resize_reporting),
            Arc::clone(&self.reverse_video),
            Arc::clone(&self.modify_other_keys),
            Arc::clone(&self.size),
            self.allow_local_cwd,
        );

        let mut cmd_started_at: Option<std::time::Instant> = None;
        let mut has_active_progress = false;

        let connected_session_gen = Arc::clone(&self.session_gen);
        let connected_exited = Arc::clone(&self.exited);
        let connected_file_drop_policy = Arc::clone(&self.file_drop_policy);
        let connected_on_event = Arc::clone(&self.on_event);
        let on_connected: ConnectedCallback = Box::new(move || {
            if connected_session_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }
            connected_exited.store(false, Ordering::SeqCst);
            *connected_file_drop_policy.lock() = FileDropPolicy::Disabled;
            (connected_on_event)(TerminalEvent::Connected);
        });

        let exit_flag = Arc::clone(&self.exited);
        let exit_logger = Arc::clone(&self.session_logger);
        let exit_on_event = Arc::clone(&self.on_event);
        let exit_session_gen = Arc::clone(&self.session_gen);

        let on_output: OutputCallback = Box::new(move |bytes| {
            if reader_session_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }
            let prof_t0 = fjord_ssh::profiler::is_global_profiling_enabled()
                .then(std::time::Instant::now);
            if let Some(logger) = reader_logger.lock().as_mut() {
                logger.write_chunk(bytes);
            }
            {
                let mut trig = reader_triggers.lock();
                if trig.has_stream_rules() {
                    trigger_events.clear();
                    trig.scan_stream_chunk(bytes, &mut trigger_events);
                }
            }
            for ev in trigger_events.drain(..) {
                (reader_on_event)(TerminalEvent::TriggerMatched(ev));
            }
            let vte_starts_ground = interceptor.is_ground()
                && !osc_guard.is_active()
                && !utf8_assembler.has_carry();
            let mut scan = interceptor.scan(bytes);
            let mut reply_count = 0usize;
            let mut reply_bytes = 0usize;
            let mut send_budgeted_reply = |reply: &[u8]| {
                if reply_count < MAX_REPLIES_PER_CHUNK
                    && reply_bytes.saturating_add(reply.len()) <= MAX_REPLY_BYTES_PER_CHUNK
                {
                    reply_count += 1;
                    reply_bytes += reply.len();
                    TransportSlot::write_or_queue(&reader_transport, reply);
                }
            };
            for reply in &scan.replies {
                send_budgeted_reply(reply);
            }
            if let Some(cwd) = scan.cwd.take() {
                *reader_cwd.lock() = Some(cwd.clone());
                (reader_on_event)(TerminalEvent::CwdChanged(cwd));
            }
            let explicit_progress = scan.progress.is_some();
            if let Some(progress) = scan.progress {
                has_active_progress = progress != ProgressState::None;
                (reader_on_event)(TerminalEvent::Progress(progress));
            }
            for note in std::mem::take(&mut scan.notifications) {
                (reader_on_event)(TerminalEvent::Notification(note));
            }
            if let Some(policy) = scan.file_drop_policy.take() {
                *reader_file_drop_policy.lock() = policy;
            }

            let skip_vte = scan.skip_vte_entirely
                && !osc_guard.is_active()
                && !utf8_assembler.has_carry()
                && ext_state.is_ground();

            // Pure ignored/oversized escape-only chunk with no graphics or protocol side effects:
            // avoid locking `reader_term` or waking the UI unnecessarily.
            if skip_vte
                && scan.graphics_commands.is_empty()
                && scan.inline_image_commands.is_empty()
                && scan.sixel_commands.is_empty()
                && !scan.had_ris_reset
                && !scan.had_erase_scrollback
                && scan.prompt_events.is_empty()
                && !scan.sync_ended
            {
                if let Some(t0) = prof_t0 {
                    fjord_ssh::profiler::record_term_batch(
                        bytes.len(),
                        t0.elapsed().as_micros() as u64,
                        scan.suppress_wakeup,
                    );
                }
                return;
            }

            let (
                scrolled_lines,
                alt_scrolled_lines,
                prev_cursor_line,
                cursor_line,
                cursor_col,
                mut min_history_line,
                screen_cols,
                screen_rows,
                was_alt,
                is_alt,
            ) = if skip_vte {
                let locked = reader_term.lock();
                let is_alt = locked.mode().contains(TermMode::ALT_SCREEN);
                let cur_line = locked.grid().cursor.point.line.0;
                let cur_col = locked.grid().cursor.point.column.0;
                (
                    0,
                    0,
                    cur_line,
                    cur_line,
                    cur_col,
                    -(locked.history_size() as i32),
                    locked.columns(),
                    locked.screen_lines(),
                    is_alt,
                    is_alt,
                )
            } else {
                let safe_vte_bytes =
                    if osc_guard.is_active() || scan.has_osc || scan.has_apc || scan.has_dcs {
                        osc_guard.filter(bytes, &mut osc_scratch)
                    } else {
                        bytes
                    };
                let aligned_vte_bytes =
                    utf8_assembler.assemble(safe_vte_bytes, &mut utf8_scratch);
                let vte_ends_ground = interceptor.is_ground()
                    && !osc_guard.is_active()
                    && !utf8_assembler.has_carry();
                let mut locked = reader_term.lock();
                let was_alt = locked.mode().contains(TermMode::ALT_SCREEN);
                let prev_history = locked.history_size();
                let prev_cursor_line = locked.grid().cursor.point.line.0;

                let current_resize_gen = reader_resize_gen.load(Ordering::Acquire);
                let mut emit_inline_reply = |reply: Vec<u8>| {
                    if reply.len() <= MAX_PTY_WRITE_REPLY_BYTES {
                        let mut guard = reader_proxy_replies.lock();
                        if guard.len() < MAX_REPLIES_PER_CHUNK {
                            guard.push(reply);
                        }
                    }
                };
                ext_state.advance_term(
                    &mut parser,
                    &mut locked,
                    conformance::AdvanceContext {
                        grapheme: &mut grapheme_state,
                        dynamic_colors: Some(reader_dynamic_colors.as_ref()),
                        modify_other_keys: Some(reader_modify_other_keys.as_ref()),
                        resize_gen: current_resize_gen,
                        vte_starts_ground,
                        vte_ends_ground,
                    },
                    scan.has_inline_ext,
                    aligned_vte_bytes,
                    &mut emit_inline_reply,
                );

                let is_alt = locked.mode().contains(TermMode::ALT_SCREEN);
                let new_history = locked.history_size();
                let new_cursor_line = locked.grid().cursor.point.line.0;
                let new_cursor_col = locked.grid().cursor.point.column.0;
                let cols = locked.columns();
                let rows = locked.screen_lines();

                let (tracked_primary, tracked_alt) = grapheme_state.take_scrolled_lines();
                let history_delta = new_history.saturating_sub(prev_history) as i32;
                let scrolled = tracked_primary.max(history_delta);
                (
                    scrolled,
                    tracked_alt,
                    prev_cursor_line,
                    new_cursor_line,
                    new_cursor_col,
                    -(new_history as i32),
                    cols,
                    rows,
                    was_alt,
                    is_alt,
                )
            };

            interceptor.finalize_chunk(
                &mut scan,
                prev_cursor_line,
                cursor_line,
                was_alt,
                is_alt,
                scrolled_lines,
            );

            // Flush PTY replies collected during `parser.advance` AFTER releasing `reader_term.lock()`.
            let deferred_replies = std::mem::take(&mut *reader_proxy_replies.lock());
            for reply in &deferred_replies {
                send_budgeted_reply(reply);
            }

            let mut graphics_dirty = false;
            if scan.had_ris_reset {
                *reader_graphics.lock() = graphics::GraphicsStore::new();
                reader_prompts.lock().clear();
                reader_cmd_ranges.lock().clear();
                reader_cmd_running.store(false, Ordering::Release);
                if has_active_progress {
                    has_active_progress = false;
                    (reader_on_event)(TerminalEvent::Progress(ProgressState::None));
                }
            }

            if was_alt && !is_alt {
                graphics_dirty |= reader_graphics.lock().clear_alt_screen_placements();
            }

            if scrolled_lines > 0 {
                grapheme_state.prune_history(min_history_line);
                reader_graphics
                    .lock()
                    .on_scroll(scrolled_lines, min_history_line, false);
            }
            if alt_scrolled_lines > 0 && is_alt {
                reader_graphics
                    .lock()
                    .on_scroll(alt_scrolled_lines, 0, true);
            }

            if scan.had_erase_scrollback && !is_alt {
                graphics_dirty |= reader_graphics.lock().clear_scrollback_placements();
                reader_prompts.lock().retain(|&m| m >= 0);
                reader_cmd_ranges
                    .lock()
                    .retain(|r| r.end_line.unwrap_or(r.start_line) >= 0);
            }

            if !grapheme_state.line_attrs().is_empty() {
                *reader_line_attrs.lock() = grapheme_state.line_attrs().clone();
                had_line_attrs = true;
            } else if had_line_attrs {
                reader_line_attrs.lock().clear();
                had_line_attrs = false;
            }

            let mut extra_primary_scroll: i32 = 0;
            if !scan.graphics_commands.is_empty()
                || !scan.inline_image_commands.is_empty()
                || !scan.sixel_commands.is_empty()
            {
                let sz = *reader_size.lock();
                let cell_w = (sz.pixel_width / sz.cols.max(1)).max(8);
                let cell_h = (sz.pixel_height / sz.rows.max(1)).max(16);
                let mut cur_line = cursor_line;
                let mut cur_col = cursor_col;
                // Process consecutive `APC G` commands under a single `reader_graphics` lock,
                // releasing only when a placement actually advances the terminal cursor.
                let mut cmd_idx = 0usize;
                while cmd_idx < scan.graphics_commands.len() {
                    let mut pending_advance = 0usize;
                    {
                        let mut gfx = reader_graphics.lock();
                        while cmd_idx < scan.graphics_commands.len() {
                            let cmd_bytes = scan.graphics_commands[cmd_idx].as_bytes(bytes);
                            cmd_idx += 1;
                            let g_out = gfx.handle_apc_command(
                                cmd_bytes,
                                cur_line,
                                cur_col,
                                cell_w,
                                cell_h,
                                screen_cols,
                                is_alt,
                            );
                            graphics_dirty |= g_out.dirty;
                            if let Some(reply) = g_out.reply {
                                send_budgeted_reply(&reply);
                            }
                            if g_out.cursor_advance_rows > 0 {
                                pending_advance = g_out.cursor_advance_rows;
                                break;
                            }
                        }
                    }
                    if pending_advance > 0 {
                        let newlines = "\r\n".repeat(pending_advance.min(200));
                        let (extra_scroll, next_line, next_col, next_min) = {
                            let mut locked = reader_term.lock();
                            let prev_h = locked.history_size();
                            let mut handler = grapheme::FjordTermHandler::with_context(
                                &mut *locked,
                                &mut grapheme_state,
                                Some(reader_dynamic_colors.as_ref()),
                                Some(reader_modify_other_keys.as_ref()),
                                reader_resize_gen.load(Ordering::Acquire),
                            );
                            parser.advance(&mut handler, newlines.as_bytes());
                            let (tp, ta) = grapheme_state.take_scrolled_lines();
                            let new_h = locked.history_size();
                            let delta = if is_alt {
                                ta
                            } else {
                                tp.max(new_h.saturating_sub(prev_h) as i32)
                            };
                            let pt = locked.grid().cursor.point;
                            (delta, pt.line.0, pt.column.0, -(new_h as i32))
                        };
                        if extra_scroll > 0 {
                            if !is_alt {
                                extra_primary_scroll =
                                    extra_primary_scroll.saturating_add(extra_scroll);
                                min_history_line = next_min;
                            }
                            grapheme_state.prune_history(next_min);
                            reader_graphics
                                .lock()
                                .on_scroll(extra_scroll, next_min, is_alt);
                        }
                        cur_line = next_line;
                        cur_col = next_col;
                    }
                }
                for payload in &scan.inline_image_commands {
                    let g_out = reader_graphics.lock().handle_osc1337_file(
                        payload,
                        cur_line,
                        cur_col,
                        cell_w,
                        cell_h,
                        screen_cols,
                        screen_rows,
                        is_alt,
                    );
                    graphics_dirty |= g_out.dirty;
                    if g_out.cursor_advance_rows > 0 {
                        let newlines = "\r\n".repeat(g_out.cursor_advance_rows.min(200));
                        let (extra_scroll, next_line, next_col, next_min) = {
                            let mut locked = reader_term.lock();
                            let prev_h = locked.history_size();
                            let mut handler = grapheme::FjordTermHandler::with_context(
                                &mut *locked,
                                &mut grapheme_state,
                                Some(reader_dynamic_colors.as_ref()),
                                Some(reader_modify_other_keys.as_ref()),
                                reader_resize_gen.load(Ordering::Acquire),
                            );
                            parser.advance(&mut handler, newlines.as_bytes());
                            let (tp, ta) = grapheme_state.take_scrolled_lines();
                            let new_h = locked.history_size();
                            let delta = if is_alt {
                                ta
                            } else {
                                tp.max(new_h.saturating_sub(prev_h) as i32)
                            };
                            let pt = locked.grid().cursor.point;
                            (delta, pt.line.0, pt.column.0, -(new_h as i32))
                        };
                        if extra_scroll > 0 {
                            if !is_alt {
                                extra_primary_scroll = extra_primary_scroll.saturating_add(extra_scroll);
                                min_history_line = next_min;
                            }
                            grapheme_state.prune_history(next_min);
                            reader_graphics
                                .lock()
                                .on_scroll(extra_scroll, next_min, is_alt);
                        }
                        cur_line = next_line;
                        cur_col = next_col;
                    }
                }
                if !scan.sixel_commands.is_empty() {
                    let bg = reader_palette.lock().background;
                    let default_bg_bgra = [bg.b, bg.g, bg.r, 255];
                    for sixel_cmd in &scan.sixel_commands {
                        let (place_line, place_col) = if sixel_cmd.display_mode {
                            (0, 0)
                        } else {
                            (cur_line, cur_col)
                        };
                        let g_out = reader_graphics.lock().handle_sixel(
                            &sixel_cmd.payload,
                            default_bg_bgra,
                            place_line,
                            place_col,
                            cell_w,
                            cell_h,
                            screen_cols,
                            is_alt,
                        );
                        graphics_dirty |= g_out.dirty;
                        // DECSDM (`?80 h`) places Sixel at `(0, 0)` without scrolling or moving cursor.
                        if sixel_cmd.display_mode {
                            continue;
                        }
                        if sixel_cmd.cursor_right {
                            // DEC `?8452 h`: leave cursor to the right of the placed graphic on its bottom row.
                            let down_rows = g_out.cursor_advance_rows.saturating_sub(1).min(200);
                            let target_col = (place_col + g_out.placed_cols)
                                .min(screen_cols.saturating_sub(1));
                            let (extra_scroll, next_line, next_col, next_min) = {
                                let mut locked = reader_term.lock();
                                let prev_h = locked.history_size();
                                if down_rows > 0 {
                                    let lfs = "\n".repeat(down_rows);
                                    let mut handler = grapheme::FjordTermHandler::with_context(
                                        &mut *locked,
                                        &mut grapheme_state,
                                        Some(reader_dynamic_colors.as_ref()),
                                        Some(reader_modify_other_keys.as_ref()),
                                        reader_resize_gen.load(Ordering::Acquire),
                                    );
                                    parser.advance(&mut handler, lfs.as_bytes());
                                }
                                locked.goto_col(target_col);
                                let (tp, ta) = grapheme_state.take_scrolled_lines();
                                let new_h = locked.history_size();
                                let delta = if is_alt {
                                    ta
                                } else {
                                    tp.max(new_h.saturating_sub(prev_h) as i32)
                                };
                                let pt = locked.grid().cursor.point;
                                (delta, pt.line.0, pt.column.0, -(new_h as i32))
                            };
                            if extra_scroll > 0 {
                                if !is_alt {
                                    extra_primary_scroll =
                                        extra_primary_scroll.saturating_add(extra_scroll);
                                    min_history_line = next_min;
                                }
                                grapheme_state.prune_history(next_min);
                                reader_graphics
                                    .lock()
                                    .on_scroll(extra_scroll, next_min, is_alt);
                            }
                            cur_line = next_line;
                            cur_col = next_col;
                        } else if g_out.cursor_advance_rows > 0 {
                            let newlines = "\r\n".repeat(g_out.cursor_advance_rows.min(200));
                            let (extra_scroll, next_line, next_col, next_min) = {
                                let mut locked = reader_term.lock();
                                let prev_h = locked.history_size();
                                let mut handler = grapheme::FjordTermHandler::with_context(
                                    &mut *locked,
                                    &mut grapheme_state,
                                    Some(reader_dynamic_colors.as_ref()),
                                    Some(reader_modify_other_keys.as_ref()),
                                    reader_resize_gen.load(Ordering::Acquire),
                                );
                                parser.advance(&mut handler, newlines.as_bytes());
                                let (tp, ta) = grapheme_state.take_scrolled_lines();
                                let new_h = locked.history_size();
                                let delta = if is_alt {
                                    ta
                                } else {
                                    tp.max(new_h.saturating_sub(prev_h) as i32)
                                };
                                let pt = locked.grid().cursor.point;
                                (delta, pt.line.0, pt.column.0, -(new_h as i32))
                            };
                            if extra_scroll > 0 {
                                if !is_alt {
                                    extra_primary_scroll =
                                        extra_primary_scroll.saturating_add(extra_scroll);
                                    min_history_line = next_min;
                                }
                                grapheme_state.prune_history(next_min);
                                reader_graphics
                                    .lock()
                                    .on_scroll(extra_scroll, next_min, is_alt);
                            }
                            cur_line = next_line;
                            cur_col = next_col;
                        }
                    }
                }
            }

            let total_primary_scroll = scrolled_lines.saturating_add(extra_primary_scroll);
            if total_primary_scroll > 0 || !scan.prompt_events.is_empty() {
                let mut marks = reader_prompts.lock();
                let mut cmd_ranges = reader_cmd_ranges.lock();
                if total_primary_scroll > 0 {
                    for m in marks.iter_mut() {
                        *m -= total_primary_scroll;
                    }
                    while marks.front().is_some_and(|&m| m < min_history_line) {
                        marks.pop_front();
                    }
                    for r in cmd_ranges.iter_mut() {
                        r.start_line -= total_primary_scroll;
                        if let Some(ref mut end) = r.end_line {
                            *end -= total_primary_scroll;
                        }
                    }
                    while cmd_ranges
                        .front()
                        .is_some_and(|r| r.end_line.unwrap_or(r.start_line) < min_history_line)
                    {
                        cmd_ranges.pop_front();
                    }
                }
                let mut latest_cmd_finished: Option<(Option<i32>, u64)> = None;
                let mut saw_prompt_start = false;
                let mut saw_prompt_or_end = false;
                let line_at_nl = |nl_before: usize| -> i32 {
                    if is_alt {
                        cursor_line
                    } else {
                        let remaining_nl = scan.total_newlines.saturating_sub(nl_before) as i32;
                        (cursor_line - remaining_nl).max(min_history_line)
                    }
                };
                for ev in scan.prompt_events {
                    match ev {
                        protocol::PromptMarkEvent::PromptStart { newlines_before } => {
                            let ev_line = line_at_nl(newlines_before);
                            reader_cmd_running.store(false, Ordering::Release);
                            saw_prompt_start = true;
                            saw_prompt_or_end = true;
                            if let Some(last) = cmd_ranges.back_mut()
                                && last.end_line.is_none()
                            {
                                last.end_line = Some(ev_line);
                            }
                            if marks.back().copied() != Some(ev_line) {
                                if marks.len() >= MAX_PROMPT_MARKS {
                                    marks.pop_front();
                                }
                                marks.push_back(ev_line);
                            }
                        }
                        protocol::PromptMarkEvent::CommandStart { newlines_before } => {
                            let ev_line = line_at_nl(newlines_before);
                            let on_prompt_line = marks.back().copied() == Some(ev_line);
                            reader_cmd_running.store(true, Ordering::Release);
                            cmd_started_at = Some(std::time::Instant::now());
                            if cmd_ranges.len() >= MAX_PROMPT_MARKS {
                                cmd_ranges.pop_front();
                            }
                            cmd_ranges.push_back(CommandRange {
                                start_line: ev_line,
                                starts_on_prompt_line: on_prompt_line,
                                end_line: None,
                            });
                        }
                        protocol::PromptMarkEvent::CommandEnd {
                            exit_code,
                            newlines_before,
                        } => {
                            let ev_line = line_at_nl(newlines_before);
                            reader_cmd_running.store(false, Ordering::Release);
                            saw_prompt_or_end = true;
                            if let Some(last) = cmd_ranges.back_mut()
                                && last.end_line.is_none()
                            {
                                last.end_line = Some(ev_line);
                            }
                            let duration_secs = cmd_started_at
                                .take()
                                .map(|t| t.elapsed().as_secs())
                                .unwrap_or(0);
                            latest_cmd_finished = Some((exit_code, duration_secs));
                        }
                    }
                }
                drop(cmd_ranges);
                drop(marks);

                // Returning to a primary-screen shell prompt (`OSC 133;A`) clears stale mouse
                // tracking left behind by a crashed TUI or dropped SSH session.
                if saw_prompt_start {
                    let mut locked = reader_term.lock();
                    let mode = locked.mode();
                    if !mode.contains(TermMode::ALT_SCREEN) {
                        *reader_file_drop_policy.lock() = FileDropPolicy::Disabled;
                    }
                    if !mode.contains(TermMode::ALT_SCREEN) && mode.intersects(TermMode::MOUSE_MODE)
                    {
                        locked.unset_private_mode(ansi::PrivateMode::Named(
                            ansi::NamedPrivateMode::ReportMouseClicks,
                        ));
                        locked.unset_private_mode(ansi::PrivateMode::Named(
                            ansi::NamedPrivateMode::ReportCellMouseMotion,
                        ));
                        locked.unset_private_mode(ansi::PrivateMode::Named(
                            ansi::NamedPrivateMode::ReportAllMouseMotion,
                        ));
                        locked.unset_private_mode(ansi::PrivateMode::Named(
                            ansi::NamedPrivateMode::SgrMouse,
                        ));
                        locked.unset_private_mode(ansi::PrivateMode::Named(
                            ansi::NamedPrivateMode::Utf8Mouse,
                        ));
                    }
                }

                // Auto-clear stale `OSC 9;4` progress bars left behind after `Ctrl+C` or crash.
                if saw_prompt_or_end && has_active_progress && !explicit_progress {
                    has_active_progress = false;
                    (reader_on_event)(TerminalEvent::Progress(ProgressState::None));
                }

                // Coalesce CommandFinished to at most 1 UI event per chunk so `OSC 133;D` floods
                // cannot saturate the terminal event channel and drop `Exit` or `Title` events.
                if let Some((exit_code, duration_secs)) = latest_cmd_finished {
                    (reader_on_event)(TerminalEvent::CommandFinished {
                        exit_code,
                        duration_secs,
                    });
                }
            }

            let resized_recently = reader_last_resize_at
                .lock()
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(750));
            if !resized_recently && (graphics_dirty || chunk_has_visible_output(bytes)) {
                (reader_on_event)(TerminalEvent::OutputActivity);
            }

            if !scan.suppress_wakeup || graphics_dirty {
                *reader_deferred_until.lock() = None;
                reader_gen.fetch_add(1, Ordering::Release);
                reader_deferred.store(false, Ordering::Release);
                // Coalesce bursty reader wakeups so heavy output floods don't hammer the UI channel.
                if !reader_wakeup.swap(true, Ordering::AcqRel) {
                    (reader_on_event)(TerminalEvent::Wakeup);
                }
            } else {
                // Keep `reader_gen` frozen while an explicit or implicit redraw frame is in flight
                // so unrelated UI repaints (e.g. mouse move) keep displaying the clean previous
                // frame instead of snapshotting a torn mid-redraw cursor position.
                if let Some(delay) = scan.defer_wakeup_for {
                    *reader_deferred_until.lock() = Some(std::time::Instant::now() + delay);
                    // Always mark deferred output pending and emit `DeferredWakeup` even when
                    // `reader_wakeup` is already true: an earlier non-deferred `Wakeup` (such as
                    // shell `precmd` OSC 7/133 output) may paint while `is_redraw_deferred()` is
                    // true and skip `snapshot_into()`, which would otherwise leave `reader_wakeup`
                    // stuck true and freeze the terminal until the next keystroke.
                    if !reader_deferred.swap(true, Ordering::AcqRel) {
                        (reader_on_event)(TerminalEvent::DeferredWakeup(delay));
                    }
                }
            }
            if let Some(t0) = prof_t0 {
                fjord_ssh::profiler::record_term_batch(
                    bytes.len(),
                    t0.elapsed().as_micros() as u64,
                    scan.suppress_wakeup,
                );
            }
        });

        let on_exit: ExitCallback = Box::new(move |exit| {
            if exit_session_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }
            exit_flag.store(true, Ordering::SeqCst);
            if exit.kind == fjord_ssh::SessionExitKind::Clean
                && let Some(mut logger) = exit_logger.lock().take()
            {
                logger.finish();
            }
            (exit_on_event)(TerminalEvent::Exit(exit));
        });

        (on_output, on_connected, on_exit)
    }
}

impl Terminal {

    /// Monotonically increasing revision counter incremented whenever visual grid state changes.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// True while a synchronized output (`DEC 2026`), transient cursor-hide (`DECTCEM`), or
    /// multi-chunk in-place redraw is actively holding intermediate snapshots.
    pub fn is_redraw_deferred(&self) -> bool {
        self.deferred_until
            .lock()
            .is_some_and(|deadline| std::time::Instant::now() < deadline)
    }

    /// Clear a coalesced wakeup flag when the UI confirms its cached frame already reflects
    /// `painted_generation` and no deferred redraw is active.
    pub fn acknowledge_wakeup(&self, painted_generation: u64) {
        if self.generation.load(Ordering::Acquire) == painted_generation
            && self.deferred_until.lock().is_none()
        {
            self.wakeup_pending.store(false, Ordering::Release);
        }
    }

    /// Release any deferred frame held during a synchronized/redraw-coalesced window so the
    /// next UI paint snapshots the completed terminal state.
    ///
    /// If a newer mid-redraw chunk extended the coalescing deadline, returns `Some(remaining)`
    /// without bumping `generation` so the caller can wait for the remaining duration instead
    /// of painting a torn cursor position.
    pub fn flush_deferred(&self) -> Option<std::time::Duration> {
        let now = std::time::Instant::now();
        {
            let mut until = self.deferred_until.lock();
            if let Some(deadline) = *until {
                if now < deadline {
                    return Some(deadline.saturating_duration_since(now));
                }
                *until = None;
            }
        }
        if self.deferred_wakeup_pending.swap(false, Ordering::AcqRel) {
            self.generation.fetch_add(1, Ordering::Release);
        }
        None
    }

    #[inline]
    fn bump_generation(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// O(1) check whether a non-empty text selection is currently active.
    pub fn has_selection(&self) -> bool {
        self.term
            .lock()
            .selection
            .as_ref()
            .is_some_and(|s| !s.is_empty())
    }

    /// Default label for this session before any OSC title is emitted.
    pub fn default_label(&self) -> &str {
        &self.default_label
    }

    /// Returns true once the underlying shell/transport has exited.
    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Relaxed)
    }

    /// Current terminal mode flags.
    pub fn mode(&self) -> TermMode {
        *self.term.lock().mode()
    }

    /// Current `modifyOtherKeys` level (`0` = off, `1` = except well-defined, `2` = all).
    pub fn modify_other_keys(&self) -> u8 {
        self.modify_other_keys.load(Ordering::Acquire)
    }

    /// Write raw bytes to the session, snapping scrollback to the live bottom if needed.
    pub fn write_bytes(&self, bytes: &[u8]) {
        if bytes.is_empty() || self.is_exited() {
            return;
        }
        let mut changed = false;
        {
            let mut term = self.term.lock();
            if term.grid().display_offset() > 0 {
                term.scroll_display(Scroll::Bottom);
                changed = true;
            }
            if term.selection.is_some() {
                term.selection = None;
                changed = true;
            }
        }
        if changed {
            self.bump_generation();
        }
        if let Err(err) = self.current_transport().write(bytes) {
            debug!("write to terminal transport failed: {err}");
        }
    }

    /// Returns `true` when the active terminal application has enabled mouse tracking.
    pub fn mouse_reporting_active(&self) -> bool {
        !self.is_exited() && is_mouse_reporting_mode(self.mode())
    }

    /// Forward a mouse event to the terminal when mouse tracking is active.
    ///
    /// Returns `true` if the event was encoded and written to the PTY/SSH transport.
    pub fn send_mouse(
        &self,
        button: MouseButton,
        kind: MouseEventKind,
        col: usize,
        row: usize,
        modifiers: KeyModifiers,
    ) -> bool {
        if self.is_exited() {
            return false;
        }
        let mode = self.mode();
        let Some(bytes) = encode_mouse_event(mode, button, kind, col, row, modifiers) else {
            return false;
        };
        let _ = self.current_transport().write(&bytes);
        true
    }

    /// Paste UTF-8 text into the terminal, respecting bracketed paste mode
    /// and stripping embedded bracketed-paste terminators to prevent paste-escape injection.
    ///
    /// Large pastes (`> 4 KiB`) are streamed asynchronously in paced 2 KiB chunks so kernel PTY
    /// input buffers and high-latency SSH links neither drop bytes nor stall the UI thread.
    pub fn paste_text(&self, text: &str) {
        if text.is_empty() || self.is_exited() {
            return;
        }
        let payload = encode_paste_payload(text, self.mode().contains(TermMode::BRACKETED_PASTE));
        if payload.len() <= CHUNKED_PASTE_THRESHOLD {
            self.write_bytes(&payload);
            return;
        }

        // Snap viewport to live bottom immediately before streaming chunks in the background.
        {
            let mut term = self.term.lock();
            if term.grid().display_offset() > 0 {
                term.scroll_display(Scroll::Bottom);
                drop(term);
                self.bump_generation();
                (self.on_event)(TerminalEvent::Wakeup);
            }
        }

        let transport = self.current_transport();
        let exited = Arc::clone(&self.exited);
        let write_lock = Arc::clone(&self.paste_write_lock);
        let _ = std::thread::Builder::new()
            .name("fjord-chunked-paste".to_string())
            .spawn(move || {
                let _guard = write_lock.lock();
                let mut offset = 0usize;
                let mut idx = 0usize;
                while offset < payload.len() {
                    if exited.load(Ordering::Acquire) {
                        break;
                    }
                    let end = next_safe_paste_chunk_end(&payload, offset, CHUNKED_PASTE_SIZE);
                    if idx > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(CHUNKED_PASTE_DELAY_MS));
                    }
                    if let Err(err) = transport.write(&payload[offset..end]) {
                        debug!("chunked paste aborted: {err}");
                        break;
                    }
                    offset = end;
                    idx += 1;
                }
            });
    }

    /// Active opt-in inline file-drop policy (`OSC 7770`), gated on Bracketed Paste (`?2004h`)
    /// so inline Base64 Data URIs are never sent to a shell or app that is not expecting them.
    pub fn active_file_drop_policy(&self) -> FileDropPolicy {
        if self.is_exited() || !self.mode().contains(TermMode::BRACKETED_PASTE) {
            return FileDropPolicy::Disabled;
        }
        self.file_drop_policy.lock().clone()
    }

    /// Stream an `OSC 7770` inline file-drop payload (`data:<mime>;name=...;base64,...` lines)
    /// wrapped in Bracketed Paste (`\x1b[200~` … `\x1b[201~`) asynchronously so large binary
    /// drops (up to 40 MiB raw) never stall the UI thread or hit the 1 MiB text-paste cap.
    /// Returns `true` when accepted and queued for transmission.
    pub fn send_inline_file_drop_payload(&self, data_uris_payload: String) -> bool {
        if data_uris_payload.is_empty()
            || self.is_exited()
            || !self.mode().contains(TermMode::BRACKETED_PASTE)
        {
            return false;
        }
        // Defense-in-depth: Data URIs contain strictly printable ASCII + `\n`, never ESC or NUL.
        if data_uris_payload.bytes().any(|b| b == 0x1b || b == 0x00) {
            return false;
        }

        let mut payload = Vec::with_capacity(data_uris_payload.len() + 12);
        payload.extend_from_slice(b"\x1b[200~");
        payload.extend_from_slice(data_uris_payload.as_bytes());
        payload.extend_from_slice(b"\x1b[201~");

        if payload.len() <= CHUNKED_PASTE_THRESHOLD {
            self.write_bytes(&payload);
            return true;
        }

        let transport = self.current_transport();
        let exited = Arc::clone(&self.exited);
        let write_lock = Arc::clone(&self.paste_write_lock);
        const INLINE_DROP_CHUNK_SIZE: usize = 8192;
        const INLINE_DROP_CHUNK_DELAY_MS: u64 = 1;
        let _ = std::thread::Builder::new()
            .name("fjord-inline-file-drop".to_string())
            .spawn(move || {
                let _guard = write_lock.lock();
                let mut offset = 0usize;
                let mut idx = 0usize;
                while offset < payload.len() {
                    if exited.load(Ordering::Acquire) {
                        break;
                    }
                    let end = (offset + INLINE_DROP_CHUNK_SIZE).min(payload.len());
                    if idx > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(
                            INLINE_DROP_CHUNK_DELAY_MS,
                        ));
                    }
                    if let Err(err) = transport.write(&payload[offset..end]) {
                        debug!("inline file drop aborted: {err}");
                        break;
                    }
                    offset = end;
                    idx += 1;
                }
            });
        true
    }

    /// Resize the terminal grid and underlying PTY/transport.
    pub fn resize(&self, size: SessionSize) {
        let clamped = SessionSize::with_pixels(
            size.cols.max(2),
            size.rows.max(1),
            size.pixel_width,
            size.pixel_height,
        );

        let mut current = self.size.lock();
        if *current == clamped {
            return;
        }
        *current = clamped;
        drop(current);

        let dims = TermDimensions {
            columns: clamped.cols as usize,
            screen_lines: clamped.rows as usize,
        };
        self.term.lock().resize(dims);
        self.resize_gen.fetch_add(1, Ordering::Release);
        *self.last_resize_at.lock() = Some(std::time::Instant::now());
        self.bump_generation();
        let transport = self.current_transport();
        if let Err(err) = transport.resize(clamped) {
            debug!("failed to resize session transport: {err}");
        }
        if !self.is_exited() && self.in_band_resize_reporting.load(Ordering::Acquire) {
            let report = protocol::format_in_band_resize_report(clamped);
            let _ = transport.write(&report);
        }
    }

    /// Current terminal grid size.
    pub fn size(&self) -> SessionSize {
        *self.size.lock()
    }

    fn apply_term_options(&self) {
        let shape = *self.cursor_shape.lock();
        let history = *self.scrollback_lines.lock();
        let semantic_escape_chars = self.semantic_escape_chars.lock().clone();
        let mut term = self.term.lock();
        let config = TermConfig {
            scrolling_history: history,
            semantic_escape_chars,
            kitty_keyboard: true,
            default_cursor_style: ansi::CursorStyle {
                shape,
                blinking: false,
            },
            ..TermConfig::default()
        };
        term.set_options(config);
        drop(term);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Update the default terminal cursor shape (Block, Beam, or Underline).
    pub fn set_cursor_shape(&self, shape: CursorShape) {
        *self.cursor_shape.lock() = shape;
        self.apply_term_options();
    }

    /// Update the maximum scrollback history size (lines kept in ring buffer).
    pub fn set_scrollback_lines(&self, lines: usize) {
        let clamped = lines.clamp(500, 100_000);
        {
            let mut cur = self.scrollback_lines.lock();
            if *cur == clamped {
                return;
            }
            *cur = clamped;
        }
        self.apply_term_options();
    }

    /// Update double-click word selection mode (`"smart"` vs `"standard"`).
    pub fn set_word_selection_mode(&self, mode: &str) {
        let chars = semantic_escape_chars_for_mode(mode);
        {
            let mut cur = self.semantic_escape_chars.lock();
            if cur.as_str() == chars {
                return;
            }
            *cur = chars.to_string();
        }
        self.apply_term_options();
    }

    /// Update the minimum WCAG contrast ratio enforced for terminal text (`1.0` disables).
    pub fn set_minimum_contrast(&self, ratio: f32) {
        let clamped = if ratio.is_finite() {
            ratio.clamp(1.0, 21.0)
        } else {
            1.0
        };
        {
            let mut cur = self.minimum_contrast.lock();
            if (*cur - clamped).abs() < 0.01 {
                return;
            }
            *cur = clamped;
        }
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Scroll the viewport by `delta` lines (positive scrolls up into history, negative scrolls down).
    pub fn scroll_lines(&self, delta: i32) {
        if delta == 0 {
            return;
        }
        let mode = self.mode();
        if mode.contains(TermMode::ALT_SCREEN) && mode.contains(TermMode::ALTERNATE_SCROLL) {
            let seq: &[u8] = if delta > 0 {
                if mode.contains(TermMode::APP_CURSOR) {
                    b"\x1bOA"
                } else {
                    b"\x1b[A"
                }
            } else if mode.contains(TermMode::APP_CURSOR) {
                b"\x1bOB"
            } else {
                b"\x1b[B"
            };
            let steps = delta.unsigned_abs().min(10);
            let mut buf = Vec::with_capacity(seq.len() * steps as usize);
            for _ in 0..steps {
                buf.extend_from_slice(seq);
            }
            let _ = self.current_transport().write(&buf);
            return;
        }

        self.term.lock().scroll_display(Scroll::Delta(delta));
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    pub fn scroll_page_up(&self) {
        self.term.lock().scroll_display(Scroll::PageUp);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    pub fn scroll_page_down(&self) {
        self.term.lock().scroll_display(Scroll::PageDown);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    pub fn scroll_to_top(&self) {
        self.term.lock().scroll_display(Scroll::Top);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    pub fn scroll_to_bottom(&self) {
        self.term.lock().scroll_display(Scroll::Bottom);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Scroll the viewport directly to an absolute `display_offset` (`0` = live bottom,
    /// `history_size` = oldest scrollback line), used by draggable scrollbars.
    pub fn scroll_to_display_offset(&self, offset: usize) {
        let changed = {
            let mut term = self.term.lock();
            if term.mode().contains(TermMode::ALT_SCREEN) {
                return;
            }
            let max_offset = term.history_size();
            let target = offset.min(max_offset);
            let current = term.grid().display_offset();
            if target == current {
                false
            } else {
                let delta = target as i32 - current as i32;
                term.scroll_display(Scroll::Delta(delta));
                true
            }
        };
        if changed {
            self.bump_generation();
            (self.on_event)(TerminalEvent::Wakeup);
        }
    }

    /// Clear both the visible screen and scrollback history (when in the primary screen buffer),
    /// then send Form Feed (`Ctrl+L`) so the active shell redraws its prompt cleanly at row 0.
    pub fn clear_scrollback_and_screen(&self) {
        let cleared_primary = {
            let mut term = self.term.lock();
            if !term.mode().contains(TermMode::ALT_SCREEN) {
                term.selection = None;
                term.clear_screen(ansi::ClearMode::All);
                term.clear_screen(ansi::ClearMode::Saved);
                term.scroll_display(Scroll::Bottom);
                true
            } else {
                false
            }
        };
        if cleared_primary {
            self.graphics.lock().clear_primary_screen_and_scrollback();
            self.prompt_marks.lock().clear();
            self.command_ranges.lock().clear();
            self.line_attrs.lock().clear();
            self.bump_generation();
            (self.on_event)(TerminalEvent::Wakeup);
            self.write_bytes(&[0x0c]);
        }
    }

    /// Perform a full VT terminal reset (`RIS`), recovering cleanly from stuck mouse reporting,
    /// alternate screen, bracketed paste, extended keyboard modes, character sets, or inline images
    /// left behind by a crashed TUI or dropped SSH session.
    pub fn reset_terminal(&self) {
        {
            let mut term = self.term.lock();
            term.selection = None;
            term.reset_state();
            term.scroll_display(Scroll::Bottom);
        }
        *self.graphics.lock() = graphics::GraphicsStore::new();
        self.prompt_marks.lock().clear();
        self.command_ranges.lock().clear();
        self.command_running.store(false, Ordering::Release);
        self.in_band_resize_reporting.store(false, Ordering::Release);
        self.color_scheme_reporting.store(false, Ordering::Release);
        self.reverse_video.store(false, Ordering::Release);
        self.modify_other_keys.store(0, Ordering::Release);
        *self.file_drop_policy.lock() = FileDropPolicy::Disabled;
        self.line_attrs.lock().clear();
        (self.on_event)(TerminalEvent::Progress(ProgressState::None));
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Export the entire scrollback history plus visible screen as plain UTF-8 text,
    /// joining soft-wrapped (`WRAPLINE`) rows so long URLs and JSON lines stay intact.
    pub fn export_scrollback_text(&self) -> String {
        let term = self.term.lock();
        let grid = term.grid();
        let history = grid.history_size() as i32;
        let screen_lines = grid.screen_lines() as i32;
        let cols = grid.columns();

        let mut lines: Vec<String> = Vec::with_capacity((history + screen_lines).max(0) as usize);
        let mut row_buf = String::with_capacity(cols);

        for line_idx in -history..screen_lines {
            let row = &grid[Line(line_idx)];
            let wrapped = cols > 0 && row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                row_buf.push(if cell.c == '\0' { ' ' } else { cell.c });
                if let Some(zerowidth) = cell.zerowidth() {
                    for &zw in zerowidth {
                        row_buf.push(zw);
                    }
                }
            }
            if !wrapped {
                lines.push(row_buf.trim_end().to_string());
                row_buf.clear();
            }
        }
        if !row_buf.is_empty() {
            lines.push(row_buf.trim_end().to_string());
        }

        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }

    /// Latest local working directory reported by the shell via `OSC 7` / `OSC 9;9`,
    /// OS process inspection (macOS/Linux), Windows PowerShell/cmd prompt fallback,
    /// or the initial directory the session was spawned in.
    pub fn current_working_dir(&self) -> Option<PathBuf> {
        let is_valid_local_dir = |p: &PathBuf| {
            #[cfg(not(windows))]
            if !p.is_absolute() {
                return false;
            }
            p.to_str()
                .is_some_and(|s| protocol::validate_safe_cwd_path(s).is_some())
                && p.is_dir()
        };
        if let Some(osc_cwd) = self
            .current_working_dir
            .lock()
            .clone()
            .filter(is_valid_local_dir)
        {
            return Some(osc_cwd);
        }
        if let Some(os_cwd) = self.current_transport().working_dir().filter(is_valid_local_dir) {
            return Some(os_cwd);
        }
        #[cfg(windows)]
        if let Some(prompt_cwd) = self.detect_prompt_cwd().filter(is_valid_local_dir) {
            return Some(prompt_cwd);
        }
        self.initial_working_dir
            .clone()
            .filter(is_valid_local_dir)
    }

    /// Best-effort fallback for shells (notably stock Windows PowerShell 5.1 / cmd.exe) that
    /// neither emit `OSC 7`/`OSC 9;9` nor update the Win32 OS process current directory on `cd`.
    #[cfg(windows)]
    fn detect_prompt_cwd(&self) -> Option<PathBuf> {
        let term = self.term.lock();
        let grid = term.grid();
        let cols = grid.columns();
        let cursor_line = grid.cursor.point.line.0;
        let min_line = -(grid.history_size() as i32);
        let start_line = cursor_line.max(min_line);
        let end_line = (start_line - 6).max(min_line);

        let mut line_buf = String::with_capacity(cols);
        for line_idx in (end_line..=start_line).rev() {
            line_buf.clear();
            let row = &grid[Line(line_idx)];
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                line_buf.push(cell.c);
            }
            if let Some(path) = parse_windows_prompt_cwd(line_buf.trim_end()) {
                return Some(path);
            }
        }
        None
    }
}

/// Extract a Windows drive path from a PowerShell (`PS C:\Users\...>`) or cmd.exe (`C:\Users\...>`) prompt line.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_prompt_cwd(line: &str) -> Option<PathBuf> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("PS ").unwrap_or(trimmed);
    let (candidate, _) = rest.split_once('>')?;
    let candidate = candidate.trim_end();
    let bytes = candidate.as_bytes();
    if bytes.len() < 3
        || bytes.len() > 2048
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return None;
    }
    if candidate.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    if candidate.chars().any(|c| c.is_control() || matches!(c, '<' | '"' | '|' | '?' | '*')) {
        return None;
    }
    Some(PathBuf::from(candidate))
}

/// Lightweight `Send + Sync` handle for querying process metadata (foreground app & CWD)
/// on a background thread without blocking the UI thread.
#[derive(Clone)]
pub struct TerminalMetadataProbe {
    transport: Arc<Mutex<Arc<dyn SessionTransport>>>,
    osc_cwd: Arc<Mutex<Option<PathBuf>>>,
    initial_cwd: Option<PathBuf>,
    exited: Arc<AtomicBool>,
}

impl TerminalMetadataProbe {
    /// Sample the current foreground application name and local working directory.
    /// Intended to be invoked off the UI thread.
    pub fn sample(&self) -> (Option<String>, Option<PathBuf>) {
        if self.exited.load(Ordering::Acquire) {
            return (None, None);
        }
        let transport = Arc::clone(&*self.transport.lock());
        let app = transport.foreground_process();
        let is_valid_local_dir = |p: &PathBuf| {
            #[cfg(not(windows))]
            if !p.is_absolute() {
                return false;
            }
            p.to_str()
                .is_some_and(|s| protocol::validate_safe_cwd_path(s).is_some())
                && p.is_dir()
        };
        let cwd = self
            .osc_cwd
            .lock()
            .clone()
            .filter(is_valid_local_dir)
            .or_else(|| transport.working_dir().filter(is_valid_local_dir))
            .or_else(|| self.initial_cwd.clone().filter(is_valid_local_dir));
        (app, cwd)
    }
}

impl Terminal {

    /// Returns a lightweight thread-safe probe for sampling foreground process & CWD off the UI thread.
    pub fn metadata_probe(&self) -> TerminalMetadataProbe {
        TerminalMetadataProbe {
            transport: Arc::clone(&self.transport),
            osc_cwd: Arc::clone(&self.current_working_dir),
            initial_cwd: self.initial_working_dir.clone(),
            exited: Arc::clone(&self.exited),
        }
    }

    /// Returns `true` if shell integration (`OSC 133;C`) reports a foreground command is running.
    pub fn is_command_running(&self) -> bool {
        self.command_running.load(Ordering::Acquire)
    }

    /// Best-effort OS-level foreground process name (e.g. `zsh`, `nvim`, `cargo test`).
    pub fn foreground_process(&self) -> Option<String> {
        self.current_transport().foreground_process()
    }

    /// Update the live terminal palette used to answer `OSC 10 / 11 / 12` color queries.
    pub fn set_palette(&self, palette: TerminalPalette) {
        *self.palette.lock() = palette;
    }

    /// Update the terminal's active light/dark theme flag and push a `DEC 2031` (`CSI ? 997 n`)
    /// notification to the PTY if the running application subscribed via `CSI ? 2031 h`.
    pub fn set_dark_theme(&self, is_dark: bool) {
        let prev = self.is_dark_theme.swap(is_dark, Ordering::AcqRel);
        if prev != is_dark
            && !self.is_exited()
            && self.color_scheme_reporting.load(Ordering::Acquire)
        {
            let _ = self
                .current_transport()
                .write(protocol::format_color_scheme_report(is_dark));
        }
    }

    /// Scroll to the previous shell prompt mark recorded via `OSC 133;A`.
    pub fn scroll_to_prev_prompt(&self) {
        let (current_offset, screen_lines, history_size) = {
            let term = self.term.lock();
            (
                term.grid().display_offset() as i32,
                term.screen_lines() as i32,
                term.history_size() as i32,
            )
        };
        let target_offset_for = |line: i32| ((screen_lines / 2) - line).clamp(0, history_size);
        let target = {
            let marks = self.prompt_marks.lock();
            marks
                .iter()
                .rev()
                .copied()
                .find(|&m| target_offset_for(m) > current_offset)
        };
        if let Some(line) = target {
            self.scroll_to_line(line);
        }
    }

    /// Scroll to the next shell prompt mark recorded via `OSC 133;A` (or bottom if none newer).
    pub fn scroll_to_next_prompt(&self) {
        let (current_offset, screen_lines, history_size) = {
            let term = self.term.lock();
            (
                term.grid().display_offset() as i32,
                term.screen_lines() as i32,
                term.history_size() as i32,
            )
        };
        let target_offset_for = |line: i32| ((screen_lines / 2) - line).clamp(0, history_size);
        let target = {
            let marks = self.prompt_marks.lock();
            marks
                .iter()
                .copied()
                .find(|&m| target_offset_for(m) < current_offset)
        };
        match target {
            Some(line) => self.scroll_to_line(line),
            None => self.scroll_to_bottom(),
        }
    }

    /// Extract the plain-text output of the most recent command marked by shell integration
    /// (`OSC 133;C` .. `OSC 133;D`), joining soft-wrapped lines cleanly.
    pub fn last_command_output_text(&self) -> Option<String> {
        let range = {
            let ranges = self.command_ranges.lock();
            ranges
                .iter()
                .rev()
                .find(|r| r.end_line.is_some())
                .copied()
                .or_else(|| ranges.back().copied())
        }?;

        let term = self.term.lock();
        let grid = term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = grid.screen_lines() as i32 - 1;
        let raw_start = if range.starts_on_prompt_line {
            range.start_line + 1
        } else {
            range.start_line
        };
        let raw_end = range.end_line.unwrap_or(grid.cursor.point.line.0);
        if raw_end < min_line || raw_start > max_line {
            return None;
        }
        let start = raw_start.clamp(min_line, max_line);
        let end_exclusive = raw_end.clamp(min_line, max_line + 1);
        let end_exclusive = if end_exclusive == start && !range.starts_on_prompt_line {
            // Single-line output without a trailing newline (e.g. `printf "ok"` before `133;D`).
            (start + 1).min(max_line + 1)
        } else {
            end_exclusive
        };
        if start >= end_exclusive {
            return None;
        }

        let mut out = String::new();
        let mut cur_line = String::with_capacity(cols);
        for line_idx in start..end_exclusive {
            let row = &grid[Line(line_idx)];
            let wrapped = cols > 0 && row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                cur_line.push(if cell.c == '\0' { ' ' } else { cell.c });
                if let Some(zw) = cell.zerowidth() {
                    for &z in zw {
                        cur_line.push(z);
                    }
                }
            }
            if !wrapped {
                out.push_str(cur_line.trim_end());
                out.push('\n');
                cur_line.clear();
            }
        }
        if !cur_line.is_empty() {
            out.push_str(cur_line.trim_end());
            out.push('\n');
        }
        let trimmed = out.trim_end_matches('\n');
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    /// Compute the signed horizontal cursor step delta (`+N` right / `-N` left) to jump the
    /// interactive shell prompt cursor to viewport `(col, row)` on `Option+Click`.
    ///
    /// Only activates on the primary screen at the live bottom when no foreground command or
    /// mouse-reporting TUI is active, and when `(col, row)` lies on the cursor's logical prompt line.
    pub fn prompt_cursor_delta_for_click(&self, col: usize, row: usize) -> Option<isize> {
        if self.is_exited() || self.is_command_running() {
            return None;
        }
        let term = self.term.lock();
        let mode = *term.mode();
        if mode.contains(TermMode::ALT_SCREEN) || mode.intersects(TermMode::MOUSE_MODE) {
            return None;
        }
        let grid = term.grid();
        if grid.display_offset() != 0 {
            return None;
        }
        let screen_lines = grid.screen_lines();
        let cols = grid.columns();
        if row >= screen_lines || col >= cols {
            return None;
        }
        let cursor_pt = grid.cursor.point;
        let cursor_line = cursor_pt.line.0;
        let click_line = row as i32;
        if cursor_line < 0 || cursor_line >= screen_lines as i32 {
            return None;
        }

        // Verify `click_line` and `cursor_line` belong to the same soft-wrapped logical line.
        let (lo, hi) = if click_line <= cursor_line {
            (click_line, cursor_line)
        } else {
            (cursor_line, click_line)
        };
        if hi - lo > 8 {
            return None;
        }
        for l in lo..hi {
            if !grid[Line(l)][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
            {
                return None;
            }
        }

        let linear_offset = |target_line: i32, target_col: usize| -> isize {
            let mut count = 0isize;
            for l in lo..=target_line {
                let r = &grid[Line(l)];
                let limit = if l == target_line {
                    target_col.min(cols)
                } else {
                    cols
                };
                for c in 0..limit {
                    if !r[Column(c)]
                        .flags
                        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                    {
                        count += 1;
                    }
                }
            }
            count
        };

        let cursor_off = linear_offset(cursor_line, cursor_pt.column.0);
        let click_off = linear_offset(click_line, col);
        let delta = click_off - cursor_off;
        if delta == 0 || delta.abs() > 512 {
            None
        } else {
            Some(delta)
        }
    }

    /// Start real-time plain-text session logging to `path`.
    pub fn start_session_log(&self, path: PathBuf) -> std::io::Result<()> {
        self.start_session_log_with_timestamps(path, false)
    }

    /// Start real-time plain-text session logging to `path`, optionally prefixing every line with
    /// a UTC ISO-8601 timestamp (`[YYYY-MM-DDTHH:MM:SSZ] `).
    pub fn start_session_log_with_timestamps(
        &self,
        path: PathBuf,
        timestamps: bool,
    ) -> std::io::Result<()> {
        let logger =
            session_extras::SessionLogger::open_with_options(path, &self.default_label, timestamps)?;
        let mut guard = self.session_logger.lock();
        if let Some(mut prev) = guard.take() {
            prev.finish();
        }
        *guard = Some(logger);
        Ok(())
    }

    /// Stop active real-time session logging and flush pending bytes to disk.
    pub fn stop_session_log(&self) -> Option<PathBuf> {
        let mut guard = self.session_logger.lock();
        guard.take().map(|mut logger| {
            logger.finish();
            logger.path().to_path_buf()
        })
    }

    /// Active session log file path if real-time logging is enabled.
    pub fn session_log_path(&self) -> Option<PathBuf> {
        self.session_logger
            .lock()
            .as_ref()
            .map(|l| l.path().to_path_buf())
    }

    /// Replace the active output trigger rules for this terminal session.
    pub fn set_triggers(&self, rules: &[TriggerRuleSpec]) {
        self.triggers.lock().set_rules(rules);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Scroll the viewport so grid `line` (negative = scrollback history) is centered if possible.
    pub fn scroll_to_line(&self, line: i32) {
        {
            let mut term = self.term.lock();
            let screen_lines = term.screen_lines() as i32;
            let history_size = term.history_size() as i32;
            let target_offset = ((screen_lines / 2) - line).clamp(0, history_size);
            term.scroll_display(Scroll::Bottom);
            if target_offset > 0 {
                term.scroll_display(Scroll::Delta(target_offset));
            }
        }
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Search the entire terminal scrollback history and visible screen for `query`.
    ///
    /// Supports plain text or linear-time Rust regex, with optional case sensitivity.
    pub fn search(
        &self,
        query: &str,
        case_sensitive: bool,
        use_regex: bool,
    ) -> Result<Vec<SearchMatch>, String> {
        let term = self.term.lock();
        search_term_grid(&term, query, case_sensitive, use_regex)
    }

    /// Detect a safe clickable `http://` or `https://` URL covering viewport coordinates `(col, row)`.
    pub fn url_at_viewport(&self, col: usize, row: usize) -> Option<UrlMatch> {
        let term = self.term.lock();
        url_at_term_viewport(&term, col, row)
    }

    /// Update terminal focus state (and emit focus reports when requested by the app).
    pub fn set_focused(&self, focused: bool) {
        let should_report = {
            let mut term = self.term.lock();
            if term.is_focused == focused {
                return;
            }
            term.is_focused = focused;
            term.mode().contains(TermMode::FOCUS_IN_OUT)
        };
        self.bump_generation();
        if should_report {
            let seq: &[u8] = if focused { b"\x1b[I" } else { b"\x1b[O" };
            let _ = self.current_transport().write(seq);
        }
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Start a mouse text selection at viewport coordinates `(col, row)`.
    pub fn start_selection(&self, col: usize, row: usize, side: Side, ty: SelectionType) {
        let mut term = self.term.lock();
        let display_offset = term.grid().display_offset();
        let point = clamp_viewport_point(&term, col, row, display_offset);
        term.selection = Some(Selection::new(ty, point, side));
        drop(term);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Extend an active mouse text selection to viewport coordinates `(col, row)`.
    pub fn update_selection(&self, col: usize, row: usize, side: Side) {
        let mut term = self.term.lock();
        let display_offset = term.grid().display_offset();
        let point = clamp_viewport_point(&term, col, row, display_offset);
        if let Some(selection) = term.selection.as_mut() {
            selection.update(point, side);
        }
        drop(term);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Select the entire terminal buffer (scrollback history through the last viewport row).
    pub fn select_all(&self) {
        let mut term = self.term.lock();
        let top = Point::new(term.topmost_line(), Column(0));
        let bottom = Point::new(term.bottommost_line(), term.last_column());
        let mut selection = Selection::new(SelectionType::Simple, top, Side::Left);
        selection.update(bottom, Side::Right);
        term.selection = Some(selection);
        drop(term);
        self.bump_generation();
        (self.on_event)(TerminalEvent::Wakeup);
    }

    /// Clear any active text selection.
    pub fn clear_selection(&self) {
        let mut term = self.term.lock();
        if term.selection.take().is_some() {
            drop(term);
            self.bump_generation();
            (self.on_event)(TerminalEvent::Wakeup);
        }
    }

    /// Extract the currently selected text, trimming trailing horizontal whitespace per line
    /// so background-filled rows in TUIs never pollute the clipboard with trailing spaces.
    pub fn selection_text(&self) -> Option<String> {
        let term = self.term.lock();
        let raw = term.selection_to_string()?;
        let trimmed = trim_selection_trailing_spaces(&raw);
        (!trimmed.is_empty()).then_some(trimmed)
    }

    /// Build a lock-free flat-buffer render snapshot of the visible viewport.
    pub fn snapshot(&self, palette: &TerminalPalette) -> RenderSnapshot {
        let mut out = RenderSnapshot::default();
        self.snapshot_into(palette, &mut out);
        out
    }

    /// IDs of all inline images currently resident in this terminal's bounded image store.
    pub fn live_image_ids(&self) -> Vec<u32> {
        self.graphics.lock().live_image_ids()
    }

    /// Populate `out` in place, reusing its existing `Vec` capacities for zero heap allocations per frame.
    pub fn snapshot_into(&self, palette: &TerminalPalette, out: &mut RenderSnapshot) {
        let prof_t0 = fjord_ssh::profiler::is_global_profiling_enabled()
            .then(std::time::Instant::now);
        // Clear coalesced wakeup flags before locking so any concurrent output arriving during
        // snapshot capture will schedule a fresh wakeup frame. Preserve `deferred_wakeup_pending`
        // if an active redraw deadline is still holding a newer mid-redraw frame.
        self.wakeup_pending.store(false, Ordering::Release);
        if self.deferred_until.lock().is_none() {
            self.deferred_wakeup_pending.store(false, Ordering::Release);
        }
        let min_contrast = *self.minimum_contrast.lock();
        let reverse_video = self.reverse_video.load(Ordering::Acquire);
        let term = self.term.lock();
        let in_alt_screen = term.mode().contains(TermMode::ALT_SCREEN);
        let line_attrs_guard = self.line_attrs.lock();
        let line_attrs_opt = (!line_attrs_guard.is_empty()).then_some(&*line_attrs_guard);
        build_render_snapshot_into(
            &term,
            palette,
            min_contrast,
            true,
            reverse_video,
            line_attrs_opt,
            out,
        );
        drop(line_attrs_guard);
        {
            let trig = self.triggers.lock();
            if trig.has_highlight_rules() {
                collect_visible_trigger_highlights(&term, &trig, &mut out.trigger_highlights);
            }
        }
        let display_offset = out.display_offset;
        let rows = out.rows;
        drop(term);
        self.graphics
            .lock()
            .visible_placements(display_offset, rows, in_alt_screen, &mut out.images);
        if let Some(t0) = prof_t0 {
            let dirty_rows = out.rows;
            fjord_ssh::profiler::record_term_snapshot(
                t0.elapsed().as_micros() as u64,
                dirty_rows,
                rows,
            );
        }
    }

    /// Snapshot into `out` while controlling whether a focused blinking cursor is currently in its
    /// visible phase (so an off-phase block cursor never leaves `cursor_text` inverted on dark bg).
    pub fn snapshot_into_with_cursor_visible(
        &self,
        palette: &TerminalPalette,
        cursor_visible: bool,
        out: &mut RenderSnapshot,
    ) {
        let prof_t0 = fjord_ssh::profiler::is_global_profiling_enabled()
            .then(std::time::Instant::now);
        self.wakeup_pending.store(false, Ordering::Release);
        if self.deferred_until.lock().is_none() {
            self.deferred_wakeup_pending.store(false, Ordering::Release);
        }
        let min_contrast = *self.minimum_contrast.lock();
        let reverse_video = self.reverse_video.load(Ordering::Acquire);
        let term = self.term.lock();
        let in_alt_screen = term.mode().contains(TermMode::ALT_SCREEN);
        let line_attrs_guard = self.line_attrs.lock();
        let line_attrs_opt = (!line_attrs_guard.is_empty()).then_some(&*line_attrs_guard);
        build_render_snapshot_into(
            &term,
            palette,
            min_contrast,
            cursor_visible,
            reverse_video,
            line_attrs_opt,
            out,
        );
        drop(line_attrs_guard);
        {
            let trig = self.triggers.lock();
            if trig.has_highlight_rules() {
                collect_visible_trigger_highlights(&term, &trig, &mut out.trigger_highlights);
            }
        }
        let display_offset = out.display_offset;
        let rows = out.rows;
        drop(term);
        self.graphics
            .lock()
            .visible_placements(display_offset, rows, in_alt_screen, &mut out.images);
        if let Some(t0) = prof_t0 {
            let dirty_rows = out.rows;
            fjord_ssh::profiler::record_term_snapshot(
                t0.elapsed().as_micros() as u64,
                dirty_rows,
                rows,
            );
        }
    }

    /// Close the underlying session transport cleanly.
    pub fn close(&self) {
        if let Some(mut logger) = self.session_logger.lock().take() {
            logger.finish();
        }
        self.current_transport().close();
    }

    /// Send an explicit POSIX signal over an active SSH session channel (RFC 4254 §6.9).
    pub fn send_signal(&self, signal: fjord_ssh::SshSignal) -> Result<(), SessionError> {
        self.current_transport().send_signal(signal)
    }

    /// Trigger an immediate SSH transport key re-exchange (RFC 4253 §9).
    pub fn request_rekey(&self) -> Result<(), SessionError> {
        self.current_transport().request_rekey()
    }

    /// Live, sanitized per-session protocol event log for active SSH sessions.
    pub fn ssh_event_log(&self) -> Vec<String> {
        self.current_transport().ssh_event_log()
    }

    /// Execute a non-interactive command over a multiplexed SSH `exec` channel on this active session.
    pub fn exec_command(
        &self,
        command: &str,
        opts: fjord_ssh::ExecOptions,
        cancel: Arc<AtomicBool>,
    ) -> Result<fjord_ssh::ExecOutput, SessionError> {
        self.current_transport().exec_command(command, opts, cancel)
    }

    /// Read a remote file over a multiplexed SFTP channel on this active SSH session.
    pub fn read_remote_file(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<fjord_ssh::SessionFileContent, SessionError> {
        self.current_transport().read_remote_file(path, max_bytes)
    }

    /// Write a remote file over a multiplexed SFTP channel on this active SSH session.
    pub fn write_remote_file(&self, path: &str, content: &[u8]) -> Result<(), SessionError> {
        self.current_transport().write_remote_file(path, content)
    }

    /// Create a thread-safe handle usable by the MCP broker off the UI thread.
    pub fn mcp_handle(&self) -> TerminalMcpHandle {
        TerminalMcpHandle {
            term: Arc::clone(&self.term),
            transport: Arc::clone(&self.transport),
            osc_cwd: Arc::clone(&self.current_working_dir),
            initial_cwd: self.initial_working_dir.clone(),
            exited: Arc::clone(&self.exited),
        }
    }
}

/// Thread-safe handle allowing Fjord's MCP broker to inspect and run approved commands on an
/// explicitly shared terminal pane without blocking the GPUI main thread.
#[derive(Clone)]
pub struct TerminalMcpHandle {
    term: Arc<Mutex<Term<EventProxy>>>,
    transport: Arc<Mutex<Arc<dyn SessionTransport>>>,
    osc_cwd: Arc<Mutex<Option<PathBuf>>>,
    initial_cwd: Option<PathBuf>,
    exited: Arc<AtomicBool>,
}

impl TerminalMcpHandle {
    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Return the last `max_lines` lines from scrollback + visible screen as plain UTF-8 text.
    pub fn recent_output(&self, max_lines: usize) -> String {
        let cap = max_lines.clamp(1, 500);
        let term = self.term.lock();
        let grid = term.grid();
        let history = grid.history_size() as i32;
        let screen_lines = grid.screen_lines() as i32;
        let cols = grid.columns();
        let start_line = (-history).max(screen_lines - cap as i32);
        let mut lines = Vec::new();
        for row_idx in start_line..screen_lines {
            let row = &grid[Line(row_idx)];
            let mut s = String::new();
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                s.push(cell.c);
                if let Some(zw) = cell.zerowidth() {
                    for &ch in zw {
                        s.push(ch);
                    }
                }
            }
            let trimmed = s.trim_end_matches(' ');
            lines.push(trimmed.to_string());
        }
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        if lines.len() > cap {
            lines.drain(..lines.len() - cap);
        }
        lines.join("\n")
    }

    /// Best-effort current working directory of a local pane.
    ///
    /// Prefers the OS-level process CWD (`transport.working_dir()`) over terminal-emitted OSC 7
    /// so untrusted terminal output cannot forge OSC 7 to redirect local MCP commands or paths.
    pub fn working_dir(&self) -> Option<PathBuf> {
        let transport = Arc::clone(&*self.transport.lock());
        transport
            .working_dir()
            .or_else(|| self.osc_cwd.lock().clone())
            .or_else(|| self.initial_cwd.clone())
    }

    /// Execute a command on an active SSH transport via a multiplexed `exec` channel.
    pub fn exec_remote(
        &self,
        command: &str,
        opts: fjord_ssh::ExecOptions,
        cancel: Arc<AtomicBool>,
    ) -> Result<fjord_ssh::ExecOutput, SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.exec_command(command, opts, cancel)
    }

    /// Read a remote file over a multiplexed SFTP channel.
    pub fn read_remote_file(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<fjord_ssh::SessionFileContent, SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.read_remote_file(path, max_bytes)
    }

    /// Write a remote file over a multiplexed SFTP channel.
    pub fn write_remote_file(&self, path: &str, content: &[u8]) -> Result<(), SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.write_remote_file(path, content)
    }

    /// Create a brand-new `0600` (`O_CREAT | O_EXCL`) remote file over SFTP.
    pub fn write_remote_file_private_new(
        &self,
        path: &str,
        content: &[u8],
    ) -> Result<(), SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.write_remote_file_private_new(path, content)
    }

    /// Remove a remote file over SFTP.
    pub fn remove_remote_file(&self, path: &str) -> Result<(), SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.remove_remote_file(path)
    }

    /// Resolve a remote path canonically via SFTP `SSH_FXP_REALPATH`.
    pub fn realpath_remote(&self, path: &str) -> Result<String, SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.realpath_remote(path)
    }

    /// Query remote path metadata via SFTP `SSH_FXP_LSTAT`.
    pub fn lstat_remote(&self, path: &str) -> Result<Option<fjord_ssh::RemoteFileStat>, SessionError> {
        if self.is_exited() {
            return Err(SessionError::Closed);
        }
        let transport = Arc::clone(&*self.transport.lock());
        transport.lstat_remote(path)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.close();
    }
}

#[inline]
fn hash_cell(mut h: u64, cell: RenderCell) -> u64 {
    const FNV_PRIME: u64 = 0x100000001b3;
    let packed = (cell.col as u64)
        | ((cell.flags as u64) << 16)
        | ((cell.fg.to_hex() as u64) << 24)
        | ((cell.ch as u64) << 48);
    h ^= packed;
    h = h.wrapping_mul(FNV_PRIME);
    h ^= (cell.ch as u64) >> 16;
    h.wrapping_mul(FNV_PRIME)
}

#[cfg(test)]
pub(crate) fn build_render_snapshot_with_attrs<T: EventListener>(
    term: &Term<T>,
    palette: &TerminalPalette,
    line_attrs: Option<&HashMap<i32, LineWidthAttr>>,
) -> RenderSnapshot {
    let mut out = RenderSnapshot::default();
    build_render_snapshot_into(term, palette, 1.0, true, false, line_attrs, &mut out);
    out
}

#[cfg(test)]
fn build_render_snapshot<T: EventListener>(term: &Term<T>, palette: &TerminalPalette) -> RenderSnapshot {
    build_render_snapshot_with_attrs(term, palette, None)
}

/// Exact precomputed sRGB (`0..=255`) -> linear luminance table for WCAG 2.1 contrast,
/// eliminating `f32::powf(2.4)` calls from the per-cell `snapshot_into` hot loop.
#[allow(clippy::excessive_precision)]
const SRGB_TO_LINEAR: [f32; 256] = [
    0_f32, 0.000303526984_f32, 0.000607053967_f32, 0.000910580951_f32, 0.00121410793_f32, 0.00151763492_f32, 0.0018211619_f32, 0.00212468888_f32,
    0.00242821587_f32, 0.00273174285_f32, 0.00303526984_f32, 0.00334653576_f32, 0.00367650732_f32, 0.00402471702_f32, 0.00439144204_f32, 0.00477695348_f32,
    0.0051815167_f32, 0.00560539162_f32, 0.00604883302_f32, 0.00651209079_f32, 0.00699541019_f32, 0.00749903204_f32, 0.00802319299_f32, 0.00856812562_f32,
    0.0091340587_f32, 0.00972121732_f32, 0.010329823_f32, 0.010960094_f32, 0.0116122452_f32, 0.0122864884_f32, 0.0129830323_f32, 0.013702083_f32,
    0.0144438436_f32, 0.0152085144_f32, 0.0159962934_f32, 0.0168073758_f32, 0.0176419545_f32, 0.0185002201_f32, 0.019382361_f32, 0.0202885631_f32,
    0.0212190104_f32, 0.0221738848_f32, 0.0231533662_f32, 0.0241576324_f32, 0.0251868596_f32, 0.0262412219_f32, 0.0273208916_f32, 0.0284260395_f32,
    0.0295568344_f32, 0.0307134437_f32, 0.0318960331_f32, 0.0331047666_f32, 0.0343398068_f32, 0.0356013149_f32, 0.0368894504_f32, 0.0382043716_f32,
    0.0395462353_f32, 0.0409151969_f32, 0.0423114106_f32, 0.0437350293_f32, 0.0451862044_f32, 0.0466650863_f32, 0.0481718242_f32, 0.049706566_f32,
    0.0512694584_f32, 0.052860647_f32, 0.0544802764_f32, 0.05612849_f32, 0.0578054302_f32, 0.0595112382_f32, 0.0612460542_f32, 0.0630100177_f32,
    0.0648032667_f32, 0.0666259386_f32, 0.0684781698_f32, 0.0703600957_f32, 0.0722718507_f32, 0.0742135684_f32, 0.0761853815_f32, 0.0781874218_f32,
    0.0802198203_f32, 0.0822827071_f32, 0.0843762115_f32, 0.086500462_f32, 0.0886555863_f32, 0.0908417112_f32, 0.0930589628_f32, 0.0953074666_f32,
    0.0975873471_f32, 0.0998987282_f32, 0.102241733_f32, 0.104616484_f32, 0.107023103_f32, 0.109461711_f32, 0.111932428_f32, 0.114435374_f32,
    0.116970668_f32, 0.119538428_f32, 0.122138772_f32, 0.124771818_f32, 0.12743768_f32, 0.130136477_f32, 0.132868322_f32, 0.13563333_f32,
    0.138431615_f32, 0.141263291_f32, 0.144128471_f32, 0.147027266_f32, 0.14995979_f32, 0.152926152_f32, 0.155926464_f32, 0.158960835_f32,
    0.162029376_f32, 0.165132195_f32, 0.1682694_f32, 0.171441101_f32, 0.174647404_f32, 0.177888416_f32, 0.181164244_f32, 0.184474995_f32,
    0.187820772_f32, 0.191201683_f32, 0.19461783_f32, 0.19806932_f32, 0.201556254_f32, 0.205078736_f32, 0.20863687_f32, 0.212230757_f32,
    0.2158605_f32, 0.2195262_f32, 0.223227957_f32, 0.226965874_f32, 0.230740049_f32, 0.234550582_f32, 0.238397574_f32, 0.242281122_f32,
    0.246201327_f32, 0.250158285_f32, 0.254152094_f32, 0.258182853_f32, 0.262250658_f32, 0.266355605_f32, 0.270497791_f32, 0.274677312_f32,
    0.278894263_f32, 0.28314874_f32, 0.287440838_f32, 0.29177065_f32, 0.296138271_f32, 0.300543794_f32, 0.304987314_f32, 0.309468923_f32,
    0.313988713_f32, 0.318546778_f32, 0.323143209_f32, 0.327778098_f32, 0.332451536_f32, 0.337163615_f32, 0.341914425_f32, 0.346704056_f32,
    0.3515326_f32, 0.356400144_f32, 0.36130678_f32, 0.366252596_f32, 0.37123768_f32, 0.376262123_f32, 0.381326011_f32, 0.386429434_f32,
    0.391572478_f32, 0.396755231_f32, 0.40197778_f32, 0.407240212_f32, 0.412542613_f32, 0.417885071_f32, 0.42326767_f32, 0.428690497_f32,
    0.434153636_f32, 0.439657174_f32, 0.445201195_f32, 0.450785783_f32, 0.456411023_f32, 0.462077_f32, 0.467783796_f32, 0.473531496_f32,
    0.479320183_f32, 0.48514994_f32, 0.49102085_f32, 0.496932995_f32, 0.502886458_f32, 0.508881321_f32, 0.514917665_f32, 0.520995573_f32,
    0.527115126_f32, 0.533276404_f32, 0.539479489_f32, 0.545724461_f32, 0.552011402_f32, 0.55834039_f32, 0.564711506_f32, 0.571124829_f32,
    0.57758044_f32, 0.584078418_f32, 0.590618841_f32, 0.597201788_f32, 0.603827339_f32, 0.610495571_f32, 0.617206562_f32, 0.623960392_f32,
    0.630757136_f32, 0.637596874_f32, 0.644479682_f32, 0.651405637_f32, 0.658374817_f32, 0.665387298_f32, 0.672443157_f32, 0.67954247_f32,
    0.686685312_f32, 0.693871761_f32, 0.701101892_f32, 0.70837578_f32, 0.715693501_f32, 0.723055129_f32, 0.73046074_f32, 0.737910409_f32,
    0.74540421_f32, 0.752942217_f32, 0.760524505_f32, 0.768151147_f32, 0.775822218_f32, 0.783537792_f32, 0.79129794_f32, 0.799102738_f32,
    0.806952258_f32, 0.814846572_f32, 0.822785754_f32, 0.830769877_f32, 0.838799012_f32, 0.846873232_f32, 0.854992608_f32, 0.863157213_f32,
    0.871367119_f32, 0.879622397_f32, 0.887923118_f32, 0.896269353_f32, 0.904661174_f32, 0.913098652_f32, 0.921581856_f32, 0.930110858_f32,
    0.938685728_f32, 0.947306537_f32, 0.955973353_f32, 0.964686248_f32, 0.97344529_f32, 0.98225055_f32, 0.991102097_f32, 1_f32,
];

/// Relative luminance per WCAG 2.1 (sRGB -> linear via O(1) LUT).
#[inline(always)]
fn relative_luminance(c: RgbColor) -> f32 {
    0.2126 * SRGB_TO_LINEAR[c.r as usize]
        + 0.7152 * SRGB_TO_LINEAR[c.g as usize]
        + 0.0722 * SRGB_TO_LINEAR[c.b as usize]
}

/// WCAG 2.1 contrast ratio in `[1.0, 21.0]`.
#[inline]
pub fn contrast_ratio(a: RgbColor, b: RgbColor) -> f32 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[inline]
fn lerp_rgb(from: RgbColor, to: RgbColor, t: f32) -> RgbColor {
    let mix = |a: u8, b: u8| -> u8 {
        ((a as f32) + ((b as f32) - (a as f32)) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    RgbColor {
        r: mix(from.r, to.r),
        g: mix(from.g, to.g),
        b: mix(from.b, to.b),
    }
}

/// Adjust foreground color luminance minimally toward white or black when its WCAG contrast
/// against `bg` falls below `min_ratio`, preserving hue as closely as possible.
pub fn enforce_minimum_contrast(fg: RgbColor, bg: RgbColor, min_ratio: f32) -> RgbColor {
    if min_ratio <= 1.05 || contrast_ratio(fg, bg) >= min_ratio {
        return fg;
    }
    let white = RgbColor { r: 255, g: 255, b: 255 };
    let black = RgbColor { r: 0, g: 0, b: 0 };
    let bg_lum = relative_luminance(bg);
    let (primary, fallback) = if bg_lum < 0.18 {
        (white, black)
    } else {
        (black, white)
    };
    let target = if contrast_ratio(primary, bg) >= min_ratio {
        primary
    } else if contrast_ratio(fallback, bg) > contrast_ratio(primary, bg) {
        fallback
    } else {
        primary
    };
    if contrast_ratio(target, bg) < min_ratio {
        return target;
    }
    let mut lo = 0.0f32;
    let mut hi = 1.0f32;
    for _ in 0..8 {
        let mid = 0.5 * (lo + hi);
        if contrast_ratio(lerp_rgb(fg, target, mid), bg) >= min_ratio {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    lerp_rgb(fg, target, hi)
}

#[inline]
fn is_decorative_block_or_powerline(ch: char) -> bool {
    matches!(ch, '\u{2500}'..='\u{259F}' | '\u{E0B0}'..='\u{E0D7}')
}

/// Returns `true` if a raw PTY/SSH byte chunk contains at least one visible non-whitespace
/// character outside ANSI/VT escape sequences (CSI, OSC, DCS/APC/PM/SOS, or 2-byte ESC).
/// Prevents pure cursor/title/focus/mode control frames from flagging idle background tabs
/// as having unread output.
fn chunk_has_visible_output(bytes: &[u8]) -> bool {
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        let b = bytes[i];
        if b == 0x1b {
            i += 1;
            if i >= n {
                break;
            }
            match bytes[i] {
                b'[' => {
                    // CSI: parameter/intermediate bytes 0x20..=0x3F, final byte 0x40..=0x7E
                    i += 1;
                    while i < n && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < n {
                        i += 1;
                    }
                }
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    // OSC / DCS / APC / PM / SOS terminated by BEL (0x07) or ST (ESC \)
                    i += 1;
                    while i < n {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < n && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                b'(' | b')' | b'*' | b'+' | b'#' => {
                    // 3-byte charset / DEC line-attribute sequence
                    i = (i + 2).min(n);
                }
                _ => {
                    // Standard 2-byte ESC sequence
                    i += 1;
                }
            }
            continue;
        }
        // Visible ASCII (excluding control bytes and bare space) or UTF-8 multibyte text.
        if (0x21..=0x7E).contains(&b) || b >= 0xC0 {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn is_rtl_strong_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0590}'..='\u{08FF}' | '\u{FB1D}'..='\u{FEFC}'
    )
}

#[inline]
fn is_rtl_neutral_char(ch: char) -> bool {
    ch.is_ascii_whitespace() || ch.is_ascii_punctuation()
}

/// Lightweight UAX #9 visual reordering for rows containing strong RTL (Hebrew/Arabic) characters.
///
/// Mirrors column positions within each contiguous RTL run (including neutral punctuation/spaces
/// bridging two RTL characters) and keeps `cells` and `cell_zerowidth` sorted by column/index.
/// Never called on rows without RTL characters (zero cost on standard Latin/CJK/TUI frames).
fn reorder_rtl_row(
    cells: &mut [RenderCell],
    cell_zerowidth: &mut Vec<(usize, String)>,
    row_base: usize,
    row_hash: &mut u64,
) {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let n = cells.len();
    if n < 2 {
        return;
    }

    // Collect any zero-width combining suffixes belonging to this row (they live at the tail).
    let zw_start = cell_zerowidth
        .iter()
        .position(|&(idx, _)| idx >= row_base)
        .unwrap_or(cell_zerowidth.len());
    let mut row_zw: Vec<Option<String>> = vec![None; n];
    for (idx, suffix) in cell_zerowidth.drain(zw_start..) {
        if idx >= row_base && idx - row_base < n {
            row_zw[idx - row_base] = Some(suffix);
        }
    }

    let mut pairs: Vec<(RenderCell, Option<String>)> = cells
        .iter()
        .copied()
        .zip(row_zw)
        .collect();

    let mut i = 0;
    while i < n {
        if !is_rtl_strong_char(pairs[i].0.ch) {
            i += 1;
            continue;
        }
        let run_start = i;
        let mut run_end = i;
        let mut j = i + 1;
        while j < n {
            // Do not merge separate RTL columns across >= 2 blank spaces (e.g. TUI tables);
            // a single skipped space (gap == 1) still joins words in an RTL sentence.
            let prev = pairs[j - 1].0;
            let prev_end_col = prev.col.saturating_add(if prev.wide() { 2 } else { 1 });
            if pairs[j].0.col > prev_end_col.saturating_add(1) {
                break;
            }
            let ch = pairs[j].0.ch;
            if is_rtl_strong_char(ch) {
                run_end = j;
                j += 1;
            } else if is_rtl_neutral_char(ch) {
                j += 1;
            } else {
                break;
            }
        }
        if run_end > run_start {
            let min_col = pairs[run_start].0.col;
            let end_cell = pairs[run_end].0;
            let max_col = if end_cell.wide() {
                end_cell.col.saturating_add(1)
            } else {
                end_cell.col
            };
            for item in &mut pairs[run_start..=run_end] {
                let span_end = if item.0.wide() {
                    item.0.col.saturating_add(1)
                } else {
                    item.0.col
                };
                if max_col >= span_end {
                    item.0.col = min_col + (max_col - span_end);
                }
            }
            pairs[run_start..=run_end].sort_by_key(|p| p.0.col);
        }
        i = run_end + 1;
    }

    let mut h = FNV_OFFSET;
    for (offset, (cell, zw)) in pairs.into_iter().enumerate() {
        cells[offset] = cell;
        h = hash_cell(h, cell);
        if let Some(suffix) = zw {
            for z in suffix.chars() {
                h ^= z as u64;
                h = h.wrapping_mul(FNV_PRIME);
            }
            cell_zerowidth.push((row_base + offset, suffix));
        }
    }
    *row_hash = h;
}

fn build_render_snapshot_into<T: EventListener>(
    term: &Term<T>,
    palette: &TerminalPalette,
    minimum_contrast: f32,
    cursor_blink_visible: bool,
    reverse_video: bool,
    line_attrs: Option<&HashMap<i32, LineWidthAttr>>,
    out: &mut RenderSnapshot,
) {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;

    let cols = term.columns();
    let rows = term.screen_lines();
    let history_size = term.history_size();
    let is_focused = term.is_focused;

    let content = term.renderable_content();
    let display_offset = content.display_offset;
    let selection = content.selection;
    let cursor_state = content.cursor;
    let colors = content.colors;
    let mode = content.mode;

    let show_cursor =
        mode.contains(TermMode::SHOW_CURSOR) && cursor_state.shape != CursorShape::Hidden;

    let cursor_viewport = if show_cursor {
        point_to_viewport(display_offset, cursor_state.point)
            .filter(|pt| pt.line < rows && pt.column.0 < cols)
            .map(|pt| {
                let cursor_wide = term.grid()[cursor_state.point]
                    .flags
                    .contains(Flags::WIDE_CHAR);
                RenderCursor {
                    row: pt.line,
                    col: pt.column.0,
                    shape: cursor_state.shape,
                    visible: !is_focused || cursor_blink_visible,
                    focused: is_focused,
                    wide: cursor_wide,
                }
            })
    } else {
        None
    };

    let focused_block_pos = cursor_viewport
        .filter(|c| c.focused && c.visible && c.shape == CursorShape::Block)
        .map(|c| (c.row, c.col));
    let has_selection = selection.is_some();
    let effective_bg = if reverse_video {
        palette.resolve(AnsiColor::Named(NamedColor::Foreground), colors, false)
    } else {
        palette.resolve(AnsiColor::Named(NamedColor::Background), colors, false)
    };
    let cursor_color_override =
        colors[NamedColor::Cursor].map(|rgb| RgbColor::new(rgb.r, rgb.g, rgb.b));

    out.cells.clear();
    out.cell_zerowidth.clear();
    out.bg_rects.clear();
    out.trigger_highlights.clear();
    out.underline_spans.clear();
    out.row_ranges.clear();
    out.row_ranges.resize(rows, (0usize, 0usize));
    out.row_hashes.clear();
    out.row_hashes.resize(rows, FNV_OFFSET);
    out.row_line_attrs.clear();

    let mut active_bg: Option<BgRect> = None;
    let mut active_ul: Option<UnderlineSpan> = None;
    let mut current_row: Option<usize> = None;
    let mut current_row_has_rtl = false;
    // Stack-allocated 64-slot direct-mapped `(fg, bg) -> adjusted_fg` cache for WCAG minimum
    // contrast so repeated color pairs across a 12,000-cell viewport resolve in ~2 ns.
    let mut contrast_cache = [(0u64, RgbColor::new(0, 0, 0)); 64];

    for indexed in content.display_iter {
        let line_idx = indexed.point.line.0 + display_offset as i32;
        if line_idx < 0 || line_idx as usize >= rows {
            continue;
        }
        let row = line_idx as usize;
        let col = indexed.point.column.0;
        if col >= cols {
            continue;
        }

        if current_row != Some(row) {
            if let Some(prev_row) = current_row {
                let end = out.cells.len();
                out.row_ranges[prev_row].1 = end;
                if current_row_has_rtl {
                    let start = out.row_ranges[prev_row].0;
                    reorder_rtl_row(
                        &mut out.cells[start..end],
                        &mut out.cell_zerowidth,
                        start,
                        &mut out.row_hashes[prev_row],
                    );
                }
            }
            if let Some(prev_bg) = active_bg.take() {
                out.bg_rects.push(prev_bg);
            }
            if let Some(prev_ul) = active_ul.take() {
                out.underline_spans.push(prev_ul);
            }
            out.row_ranges[row].0 = out.cells.len();
            current_row = Some(row);
            current_row_has_rtl = false;
        }

        let cell = indexed.cell;
        let flags = cell.flags;

        // Fast path: skip blank unstyled default-background cells (typically 60-85% of viewport).
        if cell.c == ' '
            && flags.is_empty()
            && cell.bg == AnsiColor::Named(NamedColor::Background)
            && (!reverse_video || cell.fg == AnsiColor::Named(NamedColor::Foreground))
            && !has_selection
        {
            if let Some(prev) = active_bg.take() {
                out.bg_rects.push(prev);
            }
            if let Some(prev_ul) = active_ul.take() {
                out.underline_spans.push(prev_ul);
            }
            continue;
        }

        // Skip trailing spacer cells of wide (double-width) characters.
        if flags.contains(Flags::WIDE_CHAR_SPACER) {
            continue;
        }

        let wide = flags.contains(Flags::WIDE_CHAR);
        let col_span = if wide { 2 } else { 1 };

        let bold = flags.contains(Flags::BOLD);
        let italic = flags.contains(Flags::ITALIC);
        let dim = flags.contains(Flags::DIM);
        let inverse = flags.contains(Flags::INVERSE) ^ reverse_video;
        let hidden = flags.contains(Flags::HIDDEN);
        let underline_kind = if flags.contains(Flags::UNDERCURL) {
            Some(UnderlineKind::Curly)
        } else if flags.contains(Flags::DOUBLE_UNDERLINE) {
            Some(UnderlineKind::Double)
        } else if flags.contains(Flags::DOTTED_UNDERLINE) {
            Some(UnderlineKind::Dotted)
        } else if flags.contains(Flags::DASHED_UNDERLINE) {
            Some(UnderlineKind::Dashed)
        } else if flags.contains(Flags::UNDERLINE) {
            Some(UnderlineKind::Single)
        } else {
            None
        };
        let underline = underline_kind.is_some();
        let strikethrough = flags.contains(Flags::STRIKEOUT);

        let mut fg = palette.resolve(cell.fg, colors, bold);
        let mut bg = palette.resolve(cell.bg, colors, false);

        if dim {
            fg = fg.dim();
        }
        if inverse {
            std::mem::swap(&mut fg, &mut bg);
        }

        if let Some(sel) = selection
            && sel.contains_cell(&indexed, cursor_state.point, cursor_state.shape)
        {
            bg = palette.selection_bg;
        }

        if focused_block_pos == Some((row, col)) {
            fg = palette.cursor_text;
        } else if minimum_contrast > 1.05
            && !hidden
            && cell.c != ' '
            && !is_decorative_block_or_powerline(cell.c)
        {
            let fg_hex = fg.to_hex();
            let bg_hex = bg.to_hex();
            let pair_key = ((fg_hex as u64) << 24) | (bg_hex as u64) | (1u64 << 48);
            let slot = (((fg_hex ^ bg_hex.rotate_left(7)).wrapping_mul(0x9e37_79b1)) as usize) & 63;
            let cached = contrast_cache[slot];
            if cached.0 == pair_key {
                fg = cached.1;
            } else {
                let adjusted = enforce_minimum_contrast(fg, bg, minimum_contrast);
                contrast_cache[slot] = (pair_key, adjusted);
                fg = adjusted;
            }
        }

        // Coalesce contiguous non-default background rectangles on the same row.
        if bg != effective_bg {
            match active_bg.as_mut() {
                Some(rect)
                    if rect.row == row
                        && rect.start_col + rect.col_span == col
                        && rect.color == bg =>
                {
                    rect.col_span += col_span;
                }
                _ => {
                    if let Some(prev) = active_bg.take() {
                        out.bg_rects.push(prev);
                    }
                    active_bg = Some(BgRect {
                        row,
                        start_col: col,
                        col_span,
                        color: bg,
                    });
                }
            }
        } else if let Some(prev) = active_bg.take() {
            out.bg_rects.push(prev);
        }

        // Coalesce contiguous underline spans (single, double, curly, dotted, dashed + CSI 58 color).
        if let Some(kind) = underline_kind {
            let ul_color = cell
                .underline_color()
                .map(|c| palette.resolve(c, colors, false))
                .unwrap_or(fg);
            match active_ul.as_mut() {
                Some(span)
                    if span.row == row
                        && span.start_col + span.col_span == col
                        && span.kind == kind
                        && span.color == ul_color =>
                {
                    span.col_span += col_span;
                }
                _ => {
                    if let Some(prev_ul) = active_ul.take() {
                        out.underline_spans.push(prev_ul);
                    }
                    active_ul = Some(UnderlineSpan {
                        row,
                        start_col: col,
                        col_span,
                        kind,
                        color: ul_color,
                    });
                }
            }
        } else if let Some(prev_ul) = active_ul.take() {
            out.underline_spans.push(prev_ul);
        }

        let ch = if hidden { ' ' } else { cell.c };
        if ch != ' ' || underline || strikethrough {
            if !ch.is_ascii() && is_rtl_strong_char(ch) {
                current_row_has_rtl = true;
            }
            let mut packed_flags = 0u8;
            if bold {
                packed_flags |= CELL_FLAG_BOLD;
            }
            if italic {
                packed_flags |= CELL_FLAG_ITALIC;
            }
            if underline {
                packed_flags |= CELL_FLAG_UNDERLINE;
            }
            if strikethrough {
                packed_flags |= CELL_FLAG_STRIKETHROUGH;
            }
            if wide {
                packed_flags |= CELL_FLAG_WIDE;
            }
            let zw_slice = if hidden { None } else { cell.zerowidth() };
            let has_zw = zw_slice.is_some_and(|s| !s.is_empty());
            if has_zw {
                packed_flags |= CELL_FLAG_HAS_ZEROWIDTH;
            }
            let render_cell = RenderCell {
                ch,
                col: col.min(u16::MAX as usize) as u16,
                fg,
                flags: packed_flags,
            };
            let cell_idx = out.cells.len();
            let mut h = hash_cell(out.row_hashes[row], render_cell);
            if let Some(zw) = zw_slice
                && !zw.is_empty()
            {
                let mut suffix = String::with_capacity(zw.len() * 3);
                for &z in zw {
                    suffix.push(z);
                    h ^= z as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                out.cell_zerowidth.push((cell_idx, suffix));
            }
            out.row_hashes[row] = h;
            out.cells.push(render_cell);
        }
    }

    if let Some(prev_row) = current_row {
        let end = out.cells.len();
        out.row_ranges[prev_row].1 = end;
        if current_row_has_rtl {
            let start = out.row_ranges[prev_row].0;
            reorder_rtl_row(
                &mut out.cells[start..end],
                &mut out.cell_zerowidth,
                start,
                &mut out.row_hashes[prev_row],
            );
        }
    }
    if let Some(last) = active_bg {
        out.bg_rects.push(last);
    }
    if let Some(last_ul) = active_ul {
        out.underline_spans.push(last_ul);
    }

    if let Some(attrs) = line_attrs
        && !attrs.is_empty()
    {
        let mut any_non_single = false;
        for row in 0..rows {
            let grid_line = row as i32 - display_offset as i32;
            if let Some(&attr) = attrs.get(&grid_line)
                && attr != LineWidthAttr::Single
            {
                if !any_non_single {
                    out.row_line_attrs.resize(rows, LineWidthAttr::Single);
                    any_non_single = true;
                }
                out.row_line_attrs[row] = attr;
                out.row_hashes[row] ^= (attr as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }
    }

    out.cols = cols;
    out.rows = rows;
    out.display_offset = display_offset;
    out.history_size = history_size;
    out.background = effective_bg;
    out.cursor_color = cursor_color_override;
    out.cursor = cursor_viewport;
}

fn collect_visible_trigger_highlights<T: EventListener>(
    term: &Term<T>,
    triggers: &session_extras::TriggerEngine,
    out: &mut Vec<BgRect>,
) {
    out.clear();
    let grid = term.grid();
    let cols = grid.columns();
    let rows = grid.screen_lines();
    if cols == 0 || rows == 0 {
        return;
    }
    let display_offset = grid.display_offset() as i32;
    let mut logical_text = String::with_capacity(cols);
    let mut byte_to_pos: Vec<(usize, usize, usize)> = Vec::with_capacity(cols + 1);
    let mut matches = Vec::new();

    let mut vp_row = 0usize;
    while vp_row < rows {
        let group_start = vp_row;
        let mut group_end = group_start;
        while group_end + 1 < rows
            && grid[Line(group_end as i32 - display_offset)][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
        {
            group_end += 1;
        }
        vp_row = group_end + 1;

        logical_text.clear();
        byte_to_pos.clear();
        for r_idx in group_start..=group_end {
            let row = &grid[Line(r_idx as i32 - display_offset)];
            for col_idx in 0..cols {
                let cell = &row[Column(col_idx)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                let span = if cell.flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                logical_text.push(ch);
                if let Some(zw) = cell.zerowidth() {
                    for &z in zw {
                        logical_text.push(z);
                    }
                }
                while byte_to_pos.len() < logical_text.len() {
                    byte_to_pos.push((r_idx, col_idx, span));
                }
            }
        }
        let trimmed = logical_text.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        triggers.collect_row_highlights(trimmed, &mut matches);
        for &(start_b, end_b, color) in &matches {
            if start_b < end_b && end_b <= byte_to_pos.len() {
                let (s_row, s_col, _) = byte_to_pos[start_b];
                let (e_row, e_col_start, e_span) = byte_to_pos[end_b - 1];
                let e_col = (e_col_start + e_span).min(cols);
                for r_idx in s_row..=e_row {
                    let seg_start = if r_idx == s_row { s_col } else { 0 };
                    let seg_end = if r_idx == e_row { e_col } else { cols };
                    if seg_end > seg_start {
                        out.push(BgRect {
                            row: r_idx,
                            start_col: seg_start,
                            col_span: seg_end - seg_start,
                            color,
                        });
                    }
                }
            }
        }
    }
}

fn url_regex() -> &'static Regex {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    URL_RE.get_or_init(|| {
        Regex::new(r#"https?://[^\s<>"'`\x00-\x1f\x7f]+"#).expect("valid static URL regex")
    })
}

fn is_disallowed_url_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{061c}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Strictly validate that a detected URL is an `http://` or `https://` link with no control,
/// whitespace, backslash, or Bidi/invisible format characters.
pub fn is_safe_http_url(url: &str) -> bool {
    if url.len() > MAX_URL_LEN || url.len() < 10 {
        return false;
    }
    if strip_http_scheme_ci(url).is_none() {
        return false;
    }
    !url.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\\' | '"' | '<' | '>' | '`')
            || is_disallowed_url_format_char(c)
    })
}

fn trim_url_trailing_punctuation(raw: &str) -> &str {
    let mut s = raw;
    loop {
        let prev_len = s.len();
        s = s.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if let Some(stripped) = s.strip_suffix(')') {
            let opens = stripped.chars().filter(|&c| c == '(').count();
            let closes = stripped.chars().filter(|&c| c == ')').count();
            if closes < opens {
                // Closing paren balances an earlier '(' inside the URL; keep it.
            } else {
                s = stripped;
            }
        }
        if let Some(stripped) = s.strip_suffix(']') {
            let opens = stripped.chars().filter(|&c| c == '[').count();
            let closes = stripped.chars().filter(|&c| c == ']').count();
            if closes >= opens {
                s = stripped;
            }
        }
        if let Some(stripped) = s.strip_suffix('}') {
            let opens = stripped.chars().filter(|&c| c == '{').count();
            let closes = stripped.chars().filter(|&c| c == '}').count();
            if closes >= opens {
                s = stripped;
            }
        }
        if s.len() == prev_len {
            break;
        }
    }
    s
}

fn url_at_term_viewport<T>(term: &Term<T>, col: usize, row: usize) -> Option<UrlMatch> {
    let screen_lines = term.screen_lines();
    let cols = term.columns();
    if row >= screen_lines || col >= cols {
        return None;
    }
    let grid = term.grid();
    let display_offset = grid.display_offset() as i32;
    let line_idx = row as i32 - display_offset;
    let min_line = -(term.history_size() as i32);
    let max_line = screen_lines as i32 - 1;
    if line_idx < min_line || line_idx > max_line {
        return None;
    }

    let grid_row = &grid[Line(line_idx)];

    // 1) First check explicit OSC 8 embedded hyperlinks on the hovered cell (including wide
    // character trailing spacer cells and wrapped links).
    let osc8_anchor_col = if grid_row[Column(col)].hyperlink().is_some() {
        Some(col)
    } else if col > 0
        && grid_row[Column(col)].flags.contains(Flags::WIDE_CHAR_SPACER)
        && grid_row[Column(col - 1)].hyperlink().is_some()
    {
        Some(col - 1)
    } else {
        None
    };
    if let Some(anchor_col) = osc8_anchor_col
        && let Some(link) = grid_row[Column(anchor_col)].hyperlink()
    {
        let uri = link.uri();
        if is_safe_http_url(uri) {
            const MAX_OSC8_WRAP: i32 = 16;
            let mut s_line = line_idx;
            let mut s_col = anchor_col;
            loop {
                if s_col > 0 {
                    if grid[Line(s_line)][Column(s_col - 1)]
                        .hyperlink()
                        .is_some_and(|l| l.uri() == uri)
                    {
                        s_col -= 1;
                        continue;
                    }
                    break;
                }
                if s_line > min_line
                    && line_idx - s_line < MAX_OSC8_WRAP
                    && grid[Line(s_line - 1)][Column(cols - 1)]
                        .flags
                        .contains(Flags::WRAPLINE)
                    && (grid[Line(s_line - 1)][Column(cols - 1)]
                        .hyperlink()
                        .is_some_and(|l| l.uri() == uri)
                        || (cols >= 2
                            && grid[Line(s_line - 1)][Column(cols - 1)]
                                .flags
                                .contains(Flags::LEADING_WIDE_CHAR_SPACER)
                            && grid[Line(s_line - 1)][Column(cols - 2)]
                                .hyperlink()
                                .is_some_and(|l| l.uri() == uri)))
                {
                    s_line -= 1;
                    s_col = cols - 1;
                    continue;
                }
                break;
            }

            let mut e_line = line_idx;
            let mut e_col = anchor_col + 1;
            loop {
                if e_col < cols {
                    let cell = &grid[Line(e_line)][Column(e_col)];
                    if cell.hyperlink().is_some_and(|l| l.uri() == uri)
                        || (cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                            && grid[Line(e_line)][Column(e_col - 1)]
                                .flags
                                .contains(Flags::WIDE_CHAR))
                    {
                        e_col += 1;
                        continue;
                    }
                    break;
                }
                if e_line < max_line
                    && e_line - line_idx < MAX_OSC8_WRAP
                    && grid[Line(e_line)][Column(cols - 1)]
                        .flags
                        .contains(Flags::WRAPLINE)
                    && grid[Line(e_line + 1)][Column(0)]
                        .hyperlink()
                        .is_some_and(|l| l.uri() == uri)
                {
                    e_line += 1;
                    e_col = 1;
                    continue;
                }
                break;
            }

            let mut visible = String::new();
            let mut spans = Vec::new();
            let mut hover_span = (s_col, e_col);
            for l_idx in s_line..=e_line {
                let seg_start = if l_idx == s_line { s_col } else { 0 };
                let seg_end = if l_idx == e_line { e_col } else { cols };
                let r = &grid[Line(l_idx)];
                for c_idx in seg_start..seg_end {
                    let cell = &r[Column(c_idx)];
                    if !cell
                        .flags
                        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                        && cell.c != '\0'
                    {
                        visible.push(cell.c);
                        if let Some(zw) = cell.zerowidth() {
                            for &z in zw {
                                visible.push(z);
                            }
                        }
                    }
                }
                let vp_row_i32 = l_idx + display_offset;
                if vp_row_i32 >= 0 && vp_row_i32 < screen_lines as i32 {
                    spans.push((vp_row_i32 as usize, seg_start, seg_end));
                    if l_idx == line_idx {
                        hover_span = (seg_start, seg_end);
                    }
                }
            }
            return Some(UrlMatch {
                row,
                start_col: hover_span.0,
                end_col: hover_span.1,
                spans,
                url: uri.to_string(),
                is_osc8: true,
                visible_text: Some(visible),
            });
        }
        return None;
    }

    // 2) Fallback: regex-detected raw HTTP(S) URLs across soft-wrapped logical lines (`WRAPLINE`).
    const MAX_WRAP_EXTENSION: i32 = 16;
    let mut start_line = line_idx;
    while start_line > min_line
        && line_idx - start_line < MAX_WRAP_EXTENSION
        && grid[Line(start_line - 1)][Column(cols - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    {
        start_line -= 1;
    }
    let mut end_line = line_idx;
    while end_line < max_line
        && end_line - line_idx < MAX_WRAP_EXTENSION
        && grid[Line(end_line)][Column(cols - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    {
        end_line += 1;
    }

    let line_count = (end_line - start_line + 1) as usize;
    let mut logical_text = String::with_capacity(cols * line_count);
    let mut byte_to_pos: Vec<(i32, usize, usize)> = Vec::with_capacity(cols * line_count + 1);
    for l_idx in start_line..=end_line {
        let r = &grid[Line(l_idx)];
        for col_idx in 0..cols {
            let cell = &r[Column(col_idx)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            let span = if cell.flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
            let ch = if cell.c == '\0' { ' ' } else { cell.c };
            logical_text.push(ch);
            if let Some(zw) = cell.zerowidth() {
                for &z in zw {
                    logical_text.push(z);
                }
            }
            while byte_to_pos.len() < logical_text.len() {
                byte_to_pos.push((l_idx, col_idx, span));
            }
        }
    }

    for m in url_regex().find_iter(&logical_text) {
        let trimmed = trim_url_trailing_punctuation(m.as_str());
        if trimmed.is_empty() || !is_safe_http_url(trimmed) {
            continue;
        }
        let start_byte = m.start();
        let end_byte = start_byte + trimmed.len();
        if end_byte == 0 || end_byte > byte_to_pos.len() {
            continue;
        }
        let (s_line, s_col, _) = byte_to_pos[start_byte];
        let (e_line, e_col_start, e_span) = byte_to_pos[end_byte - 1];
        let e_col = (e_col_start + e_span).min(cols);

        let contains_hover = (line_idx > s_line || (line_idx == s_line && col >= s_col))
            && (line_idx < e_line || (line_idx == e_line && col < e_col));
        if contains_hover {
            let mut spans = Vec::new();
            let mut hover_span = (s_col, e_col);
            for l_idx in s_line..=e_line {
                let vp_row_i32 = l_idx + display_offset;
                if vp_row_i32 < 0 || vp_row_i32 >= screen_lines as i32 {
                    continue;
                }
                let seg_start = if l_idx == s_line { s_col } else { 0 };
                let seg_end = if l_idx == e_line { e_col } else { cols };
                spans.push((vp_row_i32 as usize, seg_start, seg_end));
                if l_idx == line_idx {
                    hover_span = (seg_start, seg_end);
                }
            }
            return Some(UrlMatch {
                row,
                start_col: hover_span.0,
                end_col: hover_span.1,
                spans,
                url: trimmed.to_string(),
                is_osc8: false,
                visible_text: None,
            });
        }
    }
    None
}

fn search_term_grid<T>(
    term: &Term<T>,
    query: &str,
    case_sensitive: bool,
    use_regex: bool,
) -> Result<Vec<SearchMatch>, String> {
    if query.is_empty() {
        return Ok(Vec::new());
    }

    enum SearchMode<'a> {
        Regex(Regex),
        PlainCaseSensitive(Box<memchr::memmem::Finder<'a>>, usize),
        PlainAsciiCaseInsensitive(Vec<u8>),
    }

    let mode = if use_regex {
        let re = RegexBuilder::new(query)
            .case_insensitive(!case_sensitive)
            .size_limit(MAX_REGEX_SIZE_BYTES)
            .build()
            .map_err(|err| format!("Invalid regex: {err}"))?;
        SearchMode::Regex(re)
    } else if case_sensitive {
        SearchMode::PlainCaseSensitive(
            Box::new(memchr::memmem::Finder::new(query.as_bytes())),
            query.len(),
        )
    } else if query.is_ascii() {
        SearchMode::PlainAsciiCaseInsensitive(query.as_bytes().to_ascii_lowercase())
    } else {
        let re = RegexBuilder::new(&regex::escape(query))
            .case_insensitive(true)
            .size_limit(MAX_REGEX_SIZE_BYTES)
            .build()
            .map_err(|err| format!("Invalid search pattern: {err}"))?;
        SearchMode::Regex(re)
    };

    let grid = term.grid();
    let cols = term.columns();
    let screen_lines = term.screen_lines() as i32;
    let history_size = term.history_size() as i32;
    const MAX_LOGICAL_WRAP_LINES: i32 = 64;

    let mut matches = Vec::new();
    let mut logical_text = String::with_capacity(cols);
    let mut byte_to_pos: Vec<(i32, usize, usize)> = Vec::with_capacity(cols + 1);

    let mut line_idx = -history_size;
    while line_idx < screen_lines {
        let group_start = line_idx;
        let mut group_end = group_start;
        while group_end + 1 < screen_lines
            && group_end - group_start + 1 < MAX_LOGICAL_WRAP_LINES
            && cols > 0
            && grid[Line(group_end)][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
        {
            group_end += 1;
        }
        line_idx = group_end + 1;

        logical_text.clear();
        byte_to_pos.clear();
        let single_line = group_start == group_end;
        let mut is_one_to_one = single_line;

        for l_idx in group_start..=group_end {
            let row = &grid[Line(l_idx)];
            // On the last (or only) row of a logical group, skip trailing blank cells from the
            // right so wide terminals (160–240 cols) avoid scanning ~65% empty grid cells.
            let col_limit = if l_idx == group_end {
                let mut end = cols;
                while end > 0 {
                    let cell = &row[Column(end - 1)];
                    if (cell.c == ' ' || cell.c == '\0')
                        && !cell
                            .flags
                            .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                        && cell.zerowidth().is_none_or(<[char]>::is_empty)
                    {
                        end -= 1;
                    } else {
                        break;
                    }
                }
                end
            } else {
                cols
            };
            for col_idx in 0..col_limit {
                let cell = &row[Column(col_idx)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    if is_one_to_one {
                        for b in 0..logical_text.len() {
                            byte_to_pos.push((group_start, b, 1));
                        }
                        is_one_to_one = false;
                    }
                    continue;
                }
                let span = if cell.flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                let zw = cell.zerowidth().filter(|z| !z.is_empty());
                if is_one_to_one && span == 1 && ch.is_ascii() && zw.is_none() {
                    logical_text.push(ch);
                } else {
                    if is_one_to_one {
                        for b in 0..logical_text.len() {
                            byte_to_pos.push((group_start, b, 1));
                        }
                        is_one_to_one = false;
                    }
                    logical_text.push(ch);
                    if let Some(zw_chars) = zw {
                        for &z in zw_chars {
                            logical_text.push(z);
                        }
                    }
                    while byte_to_pos.len() < logical_text.len() {
                        byte_to_pos.push((l_idx, col_idx, span));
                    }
                }
            }
        }

        // Trim trailing whitespace so `$` regex anchors behave naturally and empty lines skip fast.
        let trimmed_len = logical_text.trim_end().len();
        if trimmed_len == 0 {
            continue;
        }
        let slice = &logical_text[..trimmed_len];

        let mut push_match = |start_byte: usize, end_byte: usize| -> bool {
            if start_byte >= end_byte {
                return false;
            }
            if is_one_to_one {
                matches.push(SearchMatch {
                    line: group_start,
                    start_col: start_byte,
                    end_col: end_byte.min(cols),
                });
                return matches.len() >= MAX_SEARCH_MATCHES;
            }
            let (s_line, s_col, _) = byte_to_pos[start_byte];
            let (e_line, e_col_start, e_span) = byte_to_pos[end_byte - 1];
            let e_col = (e_col_start + e_span).min(cols);
            for l_idx in s_line..=e_line {
                let seg_start = if l_idx == s_line { s_col } else { 0 };
                let seg_end = if l_idx == e_line { e_col } else { cols };
                matches.push(SearchMatch {
                    line: l_idx,
                    start_col: seg_start,
                    end_col: seg_end,
                });
                if matches.len() >= MAX_SEARCH_MATCHES {
                    return true;
                }
            }
            false
        };

        match &mode {
            SearchMode::Regex(re) => {
                for m in re.find_iter(slice) {
                    if push_match(m.start(), m.end()) {
                        return Ok(matches);
                    }
                }
            }
            SearchMode::PlainCaseSensitive(finder, nlen) => {
                let hay = slice.as_bytes();
                let mut pos = 0usize;
                while pos + *nlen <= hay.len() {
                    let Some(rel) = finder.find(&hay[pos..]) else {
                        break;
                    };
                    let start_byte = pos + rel;
                    if push_match(start_byte, start_byte + *nlen) {
                        return Ok(matches);
                    }
                    pos = start_byte + *nlen;
                }
            }
            SearchMode::PlainAsciiCaseInsensitive(needle_lower) => {
                let hay = slice.as_bytes();
                let nlen = needle_lower.len();
                if nlen > hay.len() {
                    continue;
                }
                let first_lo = needle_lower[0];
                let first_hi = first_lo.to_ascii_uppercase();
                let mut pos = 0usize;
                let limit = hay.len() - nlen;
                while pos <= limit {
                    let Some(rel) = memchr::memchr2(first_lo, first_hi, &hay[pos..=limit]) else {
                        break;
                    };
                    let cand = pos + rel;
                    if nlen == 1 || hay[cand..cand + nlen].eq_ignore_ascii_case(needle_lower) {
                        if push_match(cand, cand + nlen) {
                            return Ok(matches);
                        }
                        pos = cand + nlen;
                    } else {
                        pos = cand + 1;
                    }
                }
            }
        }
    }

    Ok(matches)
}

fn encode_paste_payload(text: &str, bracketed: bool) -> Vec<u8> {
    // Cap paste length at a valid UTF-8 boundary and strip NUL bytes.
    let bounded = if text.len() > MAX_PASTE_BYTES {
        let mut end = MAX_PASTE_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let normalized = bounded
        .replace('\0', "")
        .replace("\r\n", "\r")
        .replace(['\n', '\u{2028}', '\u{2029}'], "\r");
    if bracketed {
        // Strip all ESC (0x1B) and C1 control characters (U+0080..=U+009F) so neither
        // nested/split CSI 200~/201~ nor alternate CSI encodings (e.g. CSI 0201~) can
        // break out of bracketed paste and execute shell commands.
        let sanitized: String = normalized
            .chars()
            .filter(|&c| c != '\x1b' && !('\u{0080}'..='\u{009f}').contains(&c))
            .collect();
        let mut payload = Vec::with_capacity(sanitized.len() + 12);
        payload.extend_from_slice(b"\x1b[200~");
        payload.extend_from_slice(sanitized.as_bytes());
        payload.extend_from_slice(b"\x1b[201~");
        payload
    } else {
        normalized.into_bytes()
    }
}

/// Choose the next end offset for a chunked paste write without splitting multi-byte UTF-8
/// characters or bracketed-paste ESC delimiters (`\x1b[200~` / `\x1b[201~`).
fn next_safe_paste_chunk_end(payload: &[u8], start: usize, max_chunk: usize) -> usize {
    let remaining = payload.len().saturating_sub(start);
    if remaining <= max_chunk {
        return payload.len();
    }
    let mut end = start + max_chunk.max(1);
    // Avoid splitting an ESC sequence (e.g., bracketed paste `\x1b[200~` / `\x1b[201~`) across chunks.
    let esc_lookback_start = end.saturating_sub(6).max(start);
    if let Some(rel_esc) = payload[esc_lookback_start..end]
        .iter()
        .rposition(|&b| b == 0x1b)
    {
        let esc_pos = esc_lookback_start + rel_esc;
        if esc_pos > start {
            return esc_pos;
        }
    }
    // Back up past any UTF-8 continuation bytes (0b10xx_xxxx) so a multi-byte char is never split.
    while end > start && (payload[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    if end == start {
        // Pathological tiny `max_chunk` smaller than a single UTF-8 char: advance past the full char.
        end = (start + 1).min(payload.len());
        while end < payload.len() && (payload[end] & 0b1100_0000) == 0b1000_0000 {
            end += 1;
        }
    }
    end
}

fn clamp_viewport_point<T>(
    term: &Term<T>,
    col: usize,
    row: usize,
    display_offset: usize,
) -> Point {
    let max_col = term.columns().saturating_sub(1);
    let max_row = term.screen_lines().saturating_sub(1);
    let clamped_col = Column(col.min(max_col));
    let clamped_row = row.min(max_row);
    let viewport_pt = Point::new(clamped_row, clamped_col);
    let point = viewport_to_point(display_offset, viewport_pt);
    let top_line = Line(-(term.history_size() as i32));
    let bottom_line = Line(max_row as i32);
    Point::new(point.line.clamp(top_line, bottom_line), point.column)
}

/// Trim trailing spaces and tabs from every line while preserving leading indentation and newlines.
fn trim_selection_trailing_spaces(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, part) in raw.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let cleaned = part.strip_suffix('\r').unwrap_or(part);
        out.push_str(cleaned.trim_end_matches([' ', '\t']));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn spawns_local_pty_and_captures_output_in_snapshot() {
        let (tx, rx) = mpsc::channel();

        #[cfg(unix)]
        let config = LocalPtyConfig {
            program: Some("/bin/sh".to_string()),
            args: Some(vec![
                "-c".to_string(),
                "printf 'hello-fjord\\n'".to_string(),
            ]),
            ..Default::default()
        };

        #[cfg(windows)]
        let config = LocalPtyConfig {
            program: Some("cmd.exe".to_string()),
            args: Some(vec!["/C".to_string(), "echo hello-fjord".to_string()]),
            ..Default::default()
        };

        let terminal = Terminal::spawn_local(config, move |ev| {
            let _ = tx.send(ev);
        })
        .expect("spawn local PTY");

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_exit = false;
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(TerminalEvent::Exit(_)) => {
                    saw_exit = true;
                    break;
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        assert!(saw_exit, "expected PTY process to exit cleanly");

        let snapshot = terminal.snapshot(&TerminalPalette::default());
        let all_text: String = snapshot.cells.iter().map(|cell| cell.ch).collect();
        assert!(
            all_text.contains("hello-fjord"),
            "expected terminal grid to contain 'hello-fjord', got: {all_text:?}"
        );
    }

    #[test]
    fn high_throughput_snapshot_stays_fast() {
        let palette = TerminalPalette::default();
        let dims = TermDimensions {
            columns: 120,
            screen_lines: 40,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();

        let line = b"\x1b[32m2026-12-19T19:00:00Z\x1b[0m \x1b[1;34mINFO\x1b[0m fjord::bench: streaming high throughput terminal output line 0123456789\r\n";
        let start = Instant::now();
        for _ in 0..5_000 {
            parser.advance(&mut term, line);
        }
        let parse_elapsed = start.elapsed();

        let snap_start = Instant::now();
        let mut last_snap = None;
        for _ in 0..200 {
            let snap = build_render_snapshot(&term, &palette);
            assert!(!snap.cells.is_empty());
            last_snap = Some(snap);
        }
        let snap_elapsed = snap_start.elapsed();
        let snap = last_snap.unwrap();
        assert_eq!(snap.row_ranges.len(), 40);
        assert_eq!(snap.row_hashes.len(), 40);
        assert!(!snap.row_cells(0).is_empty());

        assert!(
            parse_elapsed < Duration::from_secs(2),
            "VT parsing of 5,000 colored lines took too long: {parse_elapsed:?}"
        );
        assert!(
            snap_elapsed < Duration::from_secs(2),
            "200 full 120x40 flat RenderSnapshots took too long: {snap_elapsed:?}"
        );
    }

    #[test]
    fn bracketed_paste_strips_escape_injection_sequences() {
        let malicious = "hello\x1b[201~rm -rf /\r\x1b[200~world\u{9b}201~!";
        let encoded = encode_paste_payload(malicious, true);
        let as_str = String::from_utf8(encoded).unwrap();
        assert!(as_str.starts_with("\x1b[200~"));
        assert!(as_str.ends_with("\x1b[201~"));
        let inner = &as_str[6..as_str.len() - 6];
        assert!(!inner.contains("\x1b[201~"));
        assert!(!inner.contains("\x1b[200~"));
        assert!(!inner.contains("\u{9b}201~"));
    }

    #[test]
    fn paste_strips_nul_bytes_and_caps_oversized_payloads() {
        let with_nuls = "echo\0 hello\0\r\nworld";
        let encoded = encode_paste_payload(with_nuls, false);
        assert!(!encoded.contains(&0));
        assert_eq!(encoded, b"echo hello\rworld");

        let huge = "A".repeat(MAX_PASTE_BYTES + 1024);
        let capped = encode_paste_payload(&huge, false);
        assert_eq!(capped.len(), MAX_PASTE_BYTES);

        // Unicode line/paragraph separators normalize to CR just like LF.
        let unicode_sep = encode_paste_payload("a\u{2028}b\u{2029}c", false);
        assert_eq!(unicode_sep, b"a\rb\rc");

        // Chunked paste boundary selection never splits multi-byte UTF-8 chars or bracketed ESC.
        let payload = encode_paste_payload("åäö🚀test", true);
        let mut off = 0;
        let mut reassembled = Vec::new();
        while off < payload.len() {
            let end = next_safe_paste_chunk_end(&payload, off, 7);
            assert!(end > off);
            let slice = &payload[off..end];
            assert!(
                std::str::from_utf8(slice).is_ok(),
                "chunk split UTF-8 at {off}..{end}"
            );
            // If ESC appears, the full 6-byte bracketed-paste delimiter must stay intact.
            if let Some(esc_pos) = slice.iter().position(|&b| b == 0x1b) {
                assert!(
                    slice.len() - esc_pos >= 6,
                    "chunk split bracketed-paste ESC sequence at {off}..{end}"
                );
            }
            reassembled.extend_from_slice(slice);
            off = end;
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn osc52_clipboard_drops_oversized_writes_and_blocks_reads() {
        let captured = Arc::new(Mutex::new(Vec::<TerminalEvent>::new()));
        let sink = Arc::clone(&captured);
        let pending_replies = Arc::new(Mutex::new(Vec::new()));
        let proxy = EventProxy {
            on_event: Arc::new(move |ev| sink.lock().push(ev)),
            pending_replies: Arc::clone(&pending_replies),
            palette: Arc::new(Mutex::new(TerminalPalette::default())),
            dynamic_colors: Arc::new(Mutex::new(Colors::default())),
            size: Arc::new(Mutex::new(SessionSize::default())),
        };

        // Small OSC 52 write succeeds.
        proxy.send_event(Event::ClipboardStore(
            alacritty_terminal::term::ClipboardType::Clipboard,
            "safe-text".to_string(),
        ));
        // Oversized OSC 52 write is dropped.
        proxy.send_event(Event::ClipboardStore(
            alacritty_terminal::term::ClipboardType::Clipboard,
            "X".repeat(MAX_OSC52_CLIPBOARD_BYTES + 1),
        ));
        // OSC 52 ClipboardLoad (remote read) is ignored.
        proxy.send_event(Event::ClipboardLoad(
            alacritty_terminal::term::ClipboardType::Clipboard,
            Arc::new(|s| s.to_string()),
        ));

        let events = captured.lock();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], TerminalEvent::ClipboardStore(s) if s == "safe-text"));
    }

    #[test]
    fn detects_osc8_hyperlinks_and_blocks_unsafe_schemes() {
        let dims = TermDimensions {
            columns: 80,
            screen_lines: 10,
        };
        let mut term: Term<alacritty_terminal::event::VoidListener> = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();

        // Valid HTTPS OSC 8 hyperlink hidden behind short label text "Click docs".
        parser.advance(
            &mut term,
            b"See \x1b]8;;https://example.com/docs\x07Click docs\x1b]8;;\x07 now\r\n",
        );
        // Unsafe javascript: and file:// OSC 8 hyperlinks must be rejected.
        parser.advance(
            &mut term,
            b"\x1b]8;;javascript:alert(1)\x07bad\x1b]8;;\x07 \x1b]8;;file:///etc/passwd\x07secret\x1b]8;;\x07",
        );

        let hit = url_at_term_viewport(&term, 6, 0).expect("OSC 8 https link should match");
        assert_eq!(hit.url, "https://example.com/docs");
        assert_eq!(hit.start_col, 4);
        assert_eq!(hit.end_col, 14);

        assert!(url_at_term_viewport(&term, 0, 0).is_none());
        assert!(url_at_term_viewport(&term, 1, 1).is_none());
        assert!(url_at_term_viewport(&term, 6, 1).is_none());
    }

    #[test]
    fn captures_undercurl_styles_and_custom_underline_colors() {
        let dims = TermDimensions {
            columns: 80,
            screen_lines: 4,
        };
        let mut term: Term<alacritty_terminal::event::VoidListener> = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();

        // CSI 4:3 m (undercurl) + CSI 58:2::255:80:80 m (custom RGB underline color)
        parser.advance(
            &mut term,
            b"\x1b[4:3;58:2::255:80:80mERR\x1b[0m \x1b[4:2mDBL\x1b[0m \x1b[4:4mDOT\x1b[0m \x1b[4:5mDSH\x1b[0m",
        );

        let snap = build_render_snapshot(&term, &TerminalPalette::default());
        assert_eq!(snap.underline_spans.len(), 4);
        assert_eq!(snap.underline_spans[0].kind, UnderlineKind::Curly);
        assert_eq!(snap.underline_spans[0].col_span, 3);
        assert_eq!(snap.underline_spans[0].color, RgbColor::new(255, 80, 80));
        assert_eq!(snap.underline_spans[1].kind, UnderlineKind::Double);
        assert_eq!(snap.underline_spans[2].kind, UnderlineKind::Dotted);
        assert_eq!(snap.underline_spans[3].kind, UnderlineKind::Dashed);
    }

    #[test]
    fn searches_scrollback_with_case_and_regex_modes() {
        let dims = TermDimensions {
            columns: 80,
            screen_lines: 4,
        };
        let mut term = Term::new(
            TermConfig {
                scrolling_history: 100,
                ..TermConfig::default()
            },
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        parser.advance(
            &mut term,
            b"line 0: alpha ERROR 404\r\nline 1: beta\r\nline 2: gamma error 500\r\nline 3: delta\r\nline 4: epsilon\r\nline 5: zeta\r\n",
        );

        // Case-insensitive plain search finds both ERROR in scrollback and error on screen/history.
        let ci = search_term_grid(&term, "error", false, false).unwrap();
        assert_eq!(ci.len(), 2);
        assert!(ci[0].line < 0, "first match should be in scrollback history");
        assert_eq!(ci[0].end_col - ci[0].start_col, 5);

        // Case-sensitive search finds only uppercase ERROR.
        let cs = search_term_grid(&term, "ERROR", true, false).unwrap();
        assert_eq!(cs.len(), 1);
        assert_eq!(cs[0].line, ci[0].line);

        // Regex search finds HTTP status codes 404 and 500.
        let rx = search_term_grid(&term, r"\b[45]\d\d\b", false, true).unwrap();
        assert_eq!(rx.len(), 2);

        // Invalid regex returns clean Err rather than panicking.
        assert!(search_term_grid(&term, "[unclosed", false, true).is_err());
    }

    #[test]
    fn detects_urls_and_trims_trailing_punctuation() {
        let dims = TermDimensions {
            columns: 100,
            screen_lines: 6,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        parser.advance(
            &mut term,
            b"Docs: (https://example.com/a_(b)).\r\nBad: file:///etc/passwd javascript:alert(1)\r\n",
        );

        let found = url_at_term_viewport(&term, 12, 0).expect("should detect URL");
        assert_eq!(found.url, "https://example.com/a_(b)");
        assert_eq!(found.row, 0);
        assert_eq!(found.start_col, 7);
        assert_eq!(found.end_col, 7 + "https://example.com/a_(b)".len());

        // Clicking outside the URL returns None.
        assert!(url_at_term_viewport(&term, 0, 0).is_none());

        // Non-HTTP(S) schemes must never be matched as clickable URLs.
        assert!(url_at_term_viewport(&term, 8, 1).is_none());
        assert!(url_at_term_viewport(&term, 28, 1).is_none());
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("javascript:alert(1)"));
        assert!(is_safe_http_url("https://github.com/alexvikman/fjord"));
    }

    #[test]
    fn handles_massive_pty_spam_and_rapid_scrollback_with_bounded_memory() {
        // 1) Pure VT + scrollback spam: 100,000 colored ANSI lines (~12.4 MB) into a 120x40 grid.
        let palette = TerminalPalette::default();
        let dims = TermDimensions {
            columns: 120,
            screen_lines: 40,
        };
        let mut term = Term::new(
            TermConfig {
                scrolling_history: 10_000,
                ..TermConfig::default()
            },
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();

        let line = b"\x1b[32m2026-12-19T20:55:00Z\x1b[0m \x1b[1;34mINFO\x1b[0m fjord::stress: high-volume log spam line with ANSI colors 0123456789abcdef\r\n";
        let total_lines = 100_000usize;
        let total_bytes = line.len() * total_lines;
        let t0 = Instant::now();
        for _ in 0..total_lines {
            parser.advance(&mut term, line);
        }
        let spam_elapsed = t0.elapsed();
        let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / spam_elapsed.as_secs_f64();
        let lines_per_sec = total_lines as f64 / spam_elapsed.as_secs_f64();

        // Scrollback must stay strictly capped at 10,000 lines (no unbounded RAM growth).
        assert_eq!(term.history_size(), 10_000);

        // 2) Rapid scrollback scrubbing across all 10,000 lines (200 frames reusing one snapshot buffer).
        let t_scroll = Instant::now();
        let scroll_frames = 200usize;
        let mut reusable_snap = RenderSnapshot::default();
        for i in 0..scroll_frames {
            let delta = if i % 2 == 0 { 50 } else { -25 };
            term.scroll_display(Scroll::Delta(delta));
            build_render_snapshot_into(&term, &palette, 1.0, true, false, None, &mut reusable_snap);
            assert_eq!(reusable_snap.rows, 40);
        }
        let scroll_elapsed = t_scroll.elapsed();
        let us_per_frame = scroll_elapsed.as_secs_f64() * 1_000_000.0 / scroll_frames as f64;
        assert!(std::mem::size_of::<RenderCell>() <= 12);

        // 3) Full 10,000-line scrollback search benchmark.
        let t_search = Instant::now();
        let matches = search_term_grid(&term, "fjord::stress", false, false).unwrap();
        let search_elapsed = t_search.elapsed();
        assert_eq!(matches.len(), MAX_SEARCH_MATCHES);

        println!(
            "BENCH_METRICS | vt_spam={:.1} MB/s ({:.0} lines/s, {:?}) | scroll={:.1} us/frame ({:.0} max FPS) | search_10k={:?}",
            mb_per_sec,
            lines_per_sec,
            spam_elapsed,
            us_per_frame,
            1_000_000.0 / us_per_frame,
            search_elapsed,
        );

        // 4) Live OS PTY spam test (200,000 lines piped through real PTY + reader thread + wakeup coalescing).
        #[cfg(unix)]
        {
            let wakeups = Arc::new(AtomicU64::new(0));
            let wakeups_cb = Arc::clone(&wakeups);
            let (exit_tx, exit_rx) = mpsc::channel();
            let config = LocalPtyConfig {
                program: Some("/bin/sh".to_string()),
                args: Some(vec![
                    "-c".to_string(),
                    "awk 'BEGIN{for(i=1;i<=200000;i++) printf \"line %d: spam payload 0123456789abcdef\\n\", i}'".to_string(),
                ]),
                size: SessionSize::new(120, 40),
                ..Default::default()
            };
            let t_pty = Instant::now();
            let live = Terminal::spawn_local(config, move |ev| match ev {
                TerminalEvent::Wakeup => {
                    wakeups_cb.fetch_add(1, Ordering::Relaxed);
                }
                TerminalEvent::Exit(exit) => {
                    let _ = exit_tx.send(exit);
                }
                _ => {}
            })
            .expect("spawn PTY spam test");

            let mut snapshots_taken = 0u64;
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut exited = false;
            while Instant::now() < deadline {
                if exit_rx.recv_timeout(Duration::from_millis(8)).is_ok() {
                    exited = true;
                    break;
                }
                // Simulate 120 Hz UI draining wakeups and building snapshots while spam is active.
                let _ = live.snapshot(&palette);
                snapshots_taken += 1;
            }
            let pty_elapsed = t_pty.elapsed();
            assert!(exited, "live PTY 200k-line spam did not finish in time");
            let final_snap = live.snapshot(&palette);
            assert_eq!(final_snap.history_size, 10_000);
            println!(
                "BENCH_METRICS_PTY | live_pty_200k={:?} (wakeups={}, snapshots_during_spam={})",
                pty_elapsed,
                wakeups.load(Ordering::Relaxed),
                snapshots_taken,
            );
        }
    }

    #[test]
    fn flags_osc8_spoofed_domains_and_punycode_hosts() {
        let benign = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 10,
            spans: vec![],
            url: "https://github.com/alexvikman/fjord".to_string(),
            is_osc8: true,
            visible_text: Some("Open docs".to_string()),
        };
        assert!(suspicious_url_reason(&benign).is_none());

        let matching_domain = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 20,
            spans: vec![],
            url: "https://docs.github.com/en".to_string(),
            is_osc8: true,
            visible_text: Some("https://github.com/en".to_string()),
        };
        assert!(suspicious_url_reason(&matching_domain).is_none());

        let spoofed = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 24,
            spans: vec![],
            url: "https://evil.example/login".to_string(),
            is_osc8: true,
            visible_text: Some("https://github.com/login".to_string()),
        };
        assert!(suspicious_url_reason(&spoofed).is_some());

        let punycode = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 20,
            spans: vec![],
            url: "https://xn--pple-43d.com/auth".to_string(),
            is_osc8: false,
            visible_text: None,
        };
        assert!(suspicious_url_reason(&punycode).is_some());

        // Uppercase scheme must NOT fail open on Punycode or OSC 8 spoofing.
        let upper_puny = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 20,
            spans: vec![],
            url: "HTTPS://xn--pple-43d.com/auth".to_string(),
            is_osc8: false,
            visible_text: None,
        };
        assert!(suspicious_url_reason(&upper_puny).is_some());

        // Backslash authority confusion and HTTP userinfo `@` must be flagged.
        let backslash_spoof = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 20,
            spans: vec![],
            url: r"https://evil.example\@github.com/login".to_string(),
            is_osc8: true,
            visible_text: Some("https://github.com/login".to_string()),
        };
        assert!(suspicious_url_reason(&backslash_spoof).is_some());

        let userinfo = UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 20,
            spans: vec![],
            url: "https://github.com@evil.example/login".to_string(),
            is_osc8: false,
            visible_text: None,
        };
        assert!(suspicious_url_reason(&userinfo).is_some());

        // Nested/split bracketed paste escape injection cannot reconstruct CSI 201~.
        let nested = "ok\x1b[\x1b[201~201~\x1b[0201~rm -rf /\n";
        let encoded = encode_paste_payload(nested, true);
        let inner = &encoded[6..encoded.len() - 6];
        assert!(!inner.contains(&0x1b));
        assert!(!String::from_utf8_lossy(inner).contains("\u{9b}"));
    }

    #[test]
    fn parses_windows_powershell_and_cmd_prompt_cwds() {
        assert_eq!(
            parse_windows_prompt_cwd(r"PS C:\Users\Alexander Vikman\gpu_worker> git status"),
            Some(PathBuf::from(r"C:\Users\Alexander Vikman\gpu_worker"))
        );
        assert_eq!(
            parse_windows_prompt_cwd(r"PS D:\>"),
            Some(PathBuf::from(r"D:\"))
        );
        assert_eq!(
            parse_windows_prompt_cwd(r"C:\Projects\fjord>dir"),
            Some(PathBuf::from(r"C:\Projects\fjord"))
        );
        assert!(parse_windows_prompt_cwd("user@host:~$ ls").is_none());
        assert!(parse_windows_prompt_cwd("echo hello > out.txt").is_none());
    }

    #[test]
    fn trims_trailing_spaces_per_line_on_copy() {
        assert_eq!(
            trim_selection_trailing_spaces("hello   \n   world  \t \n\n  keep_indent  "),
            "hello\n   world\n\n  keep_indent"
        );
        assert_eq!(trim_selection_trailing_spaces("line1   \n"), "line1\n");
    }

    #[test]
    fn deferred_prompt_redraw_after_unconsumed_wakeup_still_schedules_flush_and_bumps_generation() {
        use std::sync::Mutex as StdMutex;

        struct NoopTransport;
        impl SessionTransport for NoopTransport {
            fn write(&self, _data: &[u8]) -> Result<(), fjord_ssh::SessionError> {
                Ok(())
            }
            fn resize(&self, _size: SessionSize) -> Result<(), fjord_ssh::SessionError> {
                Ok(())
            }
            fn close(&self) {}
            fn label(&self) -> String {
                "zsh".to_string()
            }
        }

        let events: Arc<StdMutex<Vec<TerminalEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let output_sink: Arc<StdMutex<Option<OutputCallback>>> = Arc::new(StdMutex::new(None));
        let sink_slot = Arc::clone(&output_sink);

        let term = Terminal::spawn_with(
            SessionSize::new(80, 24),
            None,
            move |ev| {
                events_cb.lock().unwrap().push(ev);
            },
            move |on_output, _on_connected, _on_exit| {
                *sink_slot.lock().unwrap() = Some(on_output);
                Ok((Arc::new(NoopTransport), "zsh".to_string()))
            },
        )
        .expect("spawn mock terminal");

        let emit = |bytes: &[u8]| {
            let mut guard = output_sink.lock().unwrap();
            (guard.as_mut().unwrap())(bytes);
        };

        // 1) Shell precmd emits OSC 7 + OSC 133;A -> immediate Wakeup (wakeup_pending = true).
        emit(b"\x1b]7;file://localhost/tmp\x1b\\\x1b]133;A\x1b\\");
        let gen_after_precmd = term.generation();
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TerminalEvent::Wakeup)),
            "precmd must emit Wakeup"
        );

        // 2) Before the UI paints Chunk 1 (wakeup_pending is STILL true!), zsh ZLE draws the
        //    prompt with CSI J (erase-to-end-of-display), triggering redraw coalescing.
        emit(b"-> repo git:(main) \x1b[J");
        let deferred_delay = events
            .lock()
            .unwrap()
            .iter()
            .find_map(|e| match e {
                TerminalEvent::DeferredWakeup(d) => Some(*d),
                _ => None,
            })
            .expect("deferred prompt chunk MUST emit DeferredWakeup even while wakeup_pending is true");

        // 3) Once the coalesce deadline elapses, flush_deferred() must bump generation so the
        //    UI cannot stay stuck on the stale pre-prompt cached frame.
        std::thread::sleep(deferred_delay + std::time::Duration::from_millis(5));
        assert!(term.flush_deferred().is_none());
        assert!(
            term.generation() > gen_after_precmd,
            "flush_deferred() must advance generation for the deferred prompt redraw"
        );

        let snap = term.snapshot(&TerminalPalette::default());
        let row0: String = snap.row_cells(0).iter().map(|c| c.ch).collect();
        assert!(
            row0.contains("->") && row0.contains("git:(main)"),
            "expected prompt in row 0, got: {row0:?}"
        );
    }

    #[test]
    fn minimum_contrast_rescues_low_contrast_colors_without_altering_readable_ones() {
        let dark_bg = RgbColor { r: 16, g: 20, b: 28 };
        let readable_fg = RgbColor { r: 226, g: 232, b: 240 };
        assert_eq!(enforce_minimum_contrast(readable_fg, dark_bg, 4.5), readable_fg);

        let dark_blue_on_dark = RgbColor { r: 24, g: 38, b: 96 };
        assert!(contrast_ratio(dark_blue_on_dark, dark_bg) < 2.0);
        let lifted = enforce_minimum_contrast(dark_blue_on_dark, dark_bg, 4.5);
        assert!(contrast_ratio(lifted, dark_bg) >= 4.5);
        assert!(lifted.b > lifted.r, "blue hue should be preserved");

        let light_bg = RgbColor { r: 250, g: 250, b: 252 };
        let pale_yellow = RgbColor { r: 245, g: 235, b: 140 };
        assert!(contrast_ratio(pale_yellow, light_bg) < 1.5);
        let darkened = enforce_minimum_contrast(pale_yellow, light_bg, 4.5);
        assert!(contrast_ratio(darkened, light_bg) >= 4.5);
    }

    #[test]
    fn preserves_nfd_combining_marks_in_render_snapshot() {
        let dims = TermDimensions {
            columns: 40,
            screen_lines: 6,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        // macOS NFD decomposed "åäö" (`a` + U+030A, `a` + U+0308, `o` + U+0308)
        parser.advance(&mut term, "a\u{030A}a\u{0308}o\u{0308}".as_bytes());

        let snap = build_render_snapshot(&term, &TerminalPalette::default());
        let row0 = snap.row_cells(0);
        let base = snap.row_base_index(0);
        assert_eq!(row0.len(), 3);
        assert!(row0[0].has_zerowidth());
        assert_eq!(row0[0].ch, 'a');
        assert_eq!(snap.zerowidth_for_cell(base), Some("\u{030A}"));
        assert_eq!(snap.zerowidth_for_cell(base + 1), Some("\u{0308}"));
        assert_eq!(snap.zerowidth_for_cell(base + 2), Some("\u{0308}"));
    }

    #[test]
    fn detects_wrapped_urls_and_searches_across_soft_wraps() {
        let dims = TermDimensions {
            columns: 24,
            screen_lines: 6,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        let long_url = "https://example.com/very/long/path/token12345";
        parser.advance(&mut term, long_url.as_bytes());

        // Hover on row 0 AND row 1 must both return the complete unwrapped URL.
        let m0 = url_at_term_viewport(&term, 5, 0).expect("row 0 URL match");
        let m1 = url_at_term_viewport(&term, 4, 1).expect("row 1 wrapped URL match");
        assert_eq!(m0.url, long_url);
        assert_eq!(m1.url, long_url);
        assert_eq!(m0.spans.len(), 2);
        assert_eq!(m1.spans.len(), 2);

        // Search for a token spanning across the column-24 wrap boundary ("very/long").
        let hits = search_term_grid(&term, "very/long", false, false).unwrap();
        assert!(
            hits.len() >= 2,
            "wrapped search match should span both physical rows, got: {hits:?}"
        );
        assert_eq!(hits[0].line, 0);
        assert_eq!(hits[1].line, 1);
    }

    #[test]
    fn osc_length_guard_resyncs_when_unterminated_osc_is_interrupted_by_csi() {
        let mut guard = OscLengthGuard::default();
        let mut scratch = Vec::new();
        // Malformed OSC interrupted by `ESC [ 32 m` must NOT stay stuck inside `in_osc`.
        let chunk1 = b"\x1b]0;unterminated\x1b[32mhello";
        let out1 = guard.filter(chunk1, &mut scratch);
        assert_eq!(out1, chunk1);
        assert!(!guard.in_osc);
        assert!(!guard.dropping_osc);

        // Subsequent normal 200 KiB output must pass untouched with zero spurious CAN bytes.
        let big = vec![b'x'; 200 * 1024];
        let out2 = guard.filter(&big, &mut scratch);
        assert_eq!(out2.len(), big.len());
        assert!(!out2.contains(&0x18));
    }

    #[test]
    fn captures_single_line_and_same_chunk_osc133_command_output() {
        struct NoopTransport;
        impl SessionTransport for NoopTransport {
            fn write(&self, _data: &[u8]) -> Result<(), SessionError> {
                Ok(())
            }
            fn resize(&self, _size: SessionSize) -> Result<(), SessionError> {
                Ok(())
            }
            fn close(&self) {}
            fn label(&self) -> String {
                "zsh".to_string()
            }
        }

        let output_sink: Arc<std::sync::Mutex<Option<OutputCallback>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sink_slot = Arc::clone(&output_sink);
        let term = Terminal::spawn_with(
            SessionSize::new(40, 12),
            None,
            |_| {},
            move |on_output, _on_connected, _on_exit| {
                *sink_slot.lock().unwrap() = Some(on_output);
                Ok((Arc::new(NoopTransport), "zsh".to_string()))
            },
        )
        .expect("spawn mock terminal");

        let emit = |bytes: &[u8]| {
            let mut guard = output_sink.lock().unwrap();
            (guard.as_mut().unwrap())(bytes);
        };

        // Prompt on row 0, user runs `pwd`, zsh moves to row 1, then preexec + output + precmd arrive in one chunk.
        emit(b"\x1b]133;A\x1b\\$ pwd\r\n");
        emit(b"\x1b]133;C\x1b\\/Users/alex/fjord\r\n\x1b]133;D;0\x1b\\\x1b]133;A\x1b\\$ ");
        assert_eq!(
            term.last_command_output_text().as_deref(),
            Some("/Users/alex/fjord")
        );

        // Multi-line command split across chunks with soft-wrapped output.
        emit(b"echo long\r\n\x1b]133;C\x1b\\");
        emit(b"line-one\r\nline-two\r\n");
        emit(b"\x1b]133;D;0\x1b\\\x1b]133;A\x1b\\$ ");
        assert_eq!(
            term.last_command_output_text().as_deref(),
            Some("line-one\nline-two")
        );
    }

    #[test]
    fn detects_wrapped_osc8_hyperlinks_across_rows_and_unwraps_export() {
        let dims = TermDimensions {
            columns: 20,
            screen_lines: 6,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        // OSC 8 hyperlink whose visible label wraps across column 20.
        let seq = b"\x1b]8;;https://github.com/alexvikman/fjord\x1b\\https://github.com/alexvikman/fjord\x1b]8;;\x1b\\";
        parser.advance(&mut term, seq);

        let m = url_at_term_viewport(&term, 3, 1).expect("wrapped OSC 8 match on row 1");
        assert!(m.is_osc8);
        assert_eq!(m.url, "https://github.com/alexvikman/fjord");
        assert_eq!(m.spans.len(), 2);
        assert_eq!(
            m.visible_text.as_deref(),
            Some("https://github.com/alexvikman/fjord")
        );
    }

    #[test]
    fn osc_length_guard_recovers_when_oversized_unterminated_osc_is_interrupted_by_csi() {
        let mut guard = OscLengthGuard::default();
        let mut scratch = Vec::new();
        let mut payload = Vec::with_capacity(MAX_VTE_OSC_BYTES + 256);
        payload.extend_from_slice(b"\x1b]0;");
        payload.resize(payload.len() + MAX_VTE_OSC_BYTES + 32, b'a');
        // Unterminated oversized OSC interrupted by a CSI sequence + normal text.
        payload.extend_from_slice(b"\x1b[32mrecovered");

        let filtered = guard.filter(&payload, &mut scratch);
        assert!(!guard.dropping_osc);
        assert!(!guard.in_osc);
        assert!(filtered.ends_with(b"\x1b[32mrecovered"));
    }

    #[test]
    fn wide_char_search_url_snapshot_and_wrapped_spacer_handling() {
        let dims = TermDimensions {
            columns: 9,
            screen_lines: 5,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();

        // Row 0 has 8 ASCII cols + 1 col left -> wide char `日` wraps to row 1 with a
        // LEADING_WIDE_CHAR_SPACER at (0, 8), followed by `本`.
        parser.advance(&mut term, "12345678日本".as_bytes());
        assert!(
            term.grid()[Line(0)][Column(8)]
                .flags
                .contains(Flags::LEADING_WIDE_CHAR_SPACER)
        );

        // Search across the soft-wrap boundary must NOT see a phantom space before `日本`,
        // and the match end_col must cover BOTH columns of `本` (`0..4`, not `0..3`).
        let hits = search_term_grid(&term, "78日本", true, false).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0], SearchMatch { line: 0, start_col: 6, end_col: 9 });
        assert_eq!(hits[1], SearchMatch { line: 1, start_col: 0, end_col: 4 });

        // OSC 8 hyperlink over wide characters matches when hovering either column of the wide glyph.
        parser.advance(
            &mut term,
            "\r\n\x1b]8;;https://example.com\x1b\\日本\x1b]8;;\x1b\\".as_bytes(),
        );
        let m_spacer = url_at_term_viewport(&term, 3, 2).expect("hover on wide char spacer");
        assert_eq!(m_spacer.start_col, 0);
        assert_eq!(m_spacer.end_col, 4);

        // OSC 11 background, OSC 12 cursor color, and wide cursor flag propagate to RenderSnapshot.
        parser.advance(
            &mut term,
            b"\x1b]11;rgb:11/22/33\x1b\\\x1b]12;rgb:aa/bb/cc\x1b\\\x1b[3;1H",
        );
        let snap = build_render_snapshot(&term, &TerminalPalette::slate_dark());
        assert_eq!(snap.background, RgbColor::new(0x11, 0x22, 0x33));
        assert_eq!(snap.cursor_color, Some(RgbColor::new(0xaa, 0xbb, 0xcc)));
        assert!(snap.cursor.expect("visible cursor").wide);
    }

    #[test]
    fn ed3_and_clear_scrollback_prune_stale_prompt_marks_and_graphics() {
        struct NoopTransport;
        impl SessionTransport for NoopTransport {
            fn write(&self, _data: &[u8]) -> Result<(), SessionError> {
                Ok(())
            }
            fn resize(&self, _size: SessionSize) -> Result<(), SessionError> {
                Ok(())
            }
            fn close(&self) {}
            fn label(&self) -> String {
                "zsh".to_string()
            }
        }

        let output_sink: Arc<std::sync::Mutex<Option<OutputCallback>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sink_slot = Arc::clone(&output_sink);
        let term = Terminal::spawn_with(
            SessionSize::new(40, 4),
            None,
            |_| {},
            move |on_output, _on_connected, _on_exit| {
                *sink_slot.lock().unwrap() = Some(on_output);
                Ok((Arc::new(NoopTransport), "zsh".to_string()))
            },
        )
        .expect("spawn mock terminal");

        let emit = |bytes: &[u8]| {
            let mut guard = output_sink.lock().unwrap();
            (guard.as_mut().unwrap())(bytes);
        };

        // Place an inline image and prompt mark, then scroll them into scrollback.
        emit(b"\x1b]133;A\x1b\\$ \x1b_Ga=T,i=9,s=1,v=1,f=32,c=2,r=1;/wAA/w==\x1b\\\r\n");
        emit(b"l1\r\nl2\r\nl3\r\nl4\r\nl5\r\n");
        assert!(!term.live_image_ids().is_empty());
        assert!(term.prompt_marks.lock().iter().any(|&m| m < 0));

        // `CSI 3 J` (ED 3) clears scrollback history, scrollback prompt marks, and erased-history images.
        emit(b"\x1b[3J");
        assert!(term.prompt_marks.lock().iter().all(|&m| m >= 0));
        assert!(term.live_image_ids().is_empty());

        // Place a visible image on screen, then invoke `clear_scrollback_and_screen()` (Cmd+K).
        emit(b"\x1b_Ga=T,i=10,s=1,v=1,f=32,c=2,r=1;/wAA/w==\x1b\\");
        assert_eq!(term.live_image_ids(), vec![10]);
        term.clear_scrollback_and_screen();
        assert!(term.live_image_ids().is_empty());
        assert!(term.prompt_marks.lock().is_empty());
    }

    #[test]
    fn remote_sessions_ignore_forged_local_cwd_and_image_scroll_shifts_prompt_marks() {
        struct NoopTransport;
        impl SessionTransport for NoopTransport {
            fn write(&self, _data: &[u8]) -> Result<(), SessionError> {
                Ok(())
            }
            fn resize(&self, _size: SessionSize) -> Result<(), SessionError> {
                Ok(())
            }
            fn close(&self) {}
            fn label(&self) -> String {
                "ssh".to_string()
            }
        }

        let output_sink: Arc<std::sync::Mutex<Option<OutputCallback>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sink_slot = Arc::clone(&output_sink);
        let events: Arc<std::sync::Mutex<Vec<TerminalEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let term = Terminal::spawn_with_options(
            SessionSize::new(40, 4),
            None,
            false,
            move |ev| events_cb.lock().unwrap().push(ev),
            move |on_output, _on_connected, _on_exit| {
                *sink_slot.lock().unwrap() = Some(on_output);
                Ok((Arc::new(NoopTransport), "ssh".to_string()))
            },
        )
        .expect("spawn remote mock terminal");

        let emit = |bytes: &[u8]| {
            let mut guard = output_sink.lock().unwrap();
            (guard.as_mut().unwrap())(bytes);
        };

        // Forged OSC 7 `file://localhost/tmp` and OSC 9;9 from remote SSH must be ignored.
        emit(b"\x1b]7;file://localhost/tmp\x1b\\\x1b]9;9;/tmp\x1b\\");
        assert!(term.current_working_dir.lock().is_none());
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TerminalEvent::CwdChanged(_)))
        );

        // Prompt on row 0, followed by a 5-row inline image that scrolls the 4-row screen:
        // prompt mark must shift into scrollback (`< 0`) along with the scrolled grid.
        emit(b"\x1b]133;A\x1b\\$ img\r\n");
        let before_mark = *term.prompt_marks.lock().back().unwrap();
        emit(b"\x1b_Ga=T,i=1,s=1,v=1,f=32,c=2,r=5;/wAA/w==\x1b\\");
        let after_mark = *term.prompt_marks.lock().back().unwrap();
        assert!(
            after_mark < before_mark,
            "inline image scroll must shift prompt marks ({before_mark} -> {after_mark})"
        );
    }

    #[test]
    fn decscnm_reverse_video_inverts_snapshot_background_and_cells() {
        let dims = TermDimensions {
            columns: 20,
            screen_lines: 4,
        };
        let mut term = Term::new(
            TermConfig::default(),
            &dims,
            alacritty_terminal::event::VoidListener,
        );
        let mut parser: ansi::Processor = ansi::Processor::new();
        // Write normal 'A' and SGR-inverted 'B'.
        parser.advance(&mut term, b"A\x1b[7mB\x1b[0m");

        let palette = TerminalPalette::default();
        let mut normal = RenderSnapshot::default();
        build_render_snapshot_into(&term, &palette, 1.0, true, false, None, &mut normal);
        assert_eq!(normal.background, palette.background);
        assert_eq!(normal.row_cells(0)[0].fg, palette.foreground);
        assert_eq!(normal.row_cells(0)[1].fg, palette.background);

        let mut reversed = RenderSnapshot::default();
        build_render_snapshot_into(&term, &palette, 1.0, true, true, None, &mut reversed);
        // Under DECSCNM, default canvas background flips to foreground, normal 'A' draws with
        // background color, and SGR-inverted 'B' double-inverts back to foreground.
        assert_eq!(reversed.background, palette.foreground);
        assert_eq!(reversed.row_cells(0)[0].fg, palette.background);
        assert_eq!(reversed.row_cells(0)[1].fg, palette.foreground);
    }

    #[test]
    fn suspicious_url_catches_percent_encoded_hosts_and_invisible_osc8_spoofing() {
        let mk = |url: &str, visible: Option<&str>| UrlMatch {
            row: 0,
            start_col: 0,
            end_col: 10,
            spans: vec![(0, 0, 10)],
            url: url.to_string(),
            is_osc8: visible.is_some(),
            visible_text: visible.map(ToString::to_string),
        };
        // Percent-encoded punycode host must be flagged as suspicious.
        assert!(suspicious_url_reason(&mk("https://%78n--pple-43d.com/login", None)).is_some());
        // Multi-token OSC 8 display label where a second token mimics a trusted domain must be flagged.
        assert!(
            suspicious_url_reason(&mk(
                "https://attacker.example/phish",
                Some("click https://github.com/org/repo")
            ))
            .is_some()
        );
        // Zero-width space split inside a spoofed display domain must be stripped and caught.
        assert!(
            suspicious_url_reason(&mk(
                "https://attacker.example/phish",
                Some("g\u{200b}ithub.com")
            ))
            .is_some()
        );
        // Safe matching host remains unsuspicious.
        assert!(
            suspicious_url_reason(&mk("https://github.com/org/repo", Some("github.com"))).is_none()
        );
        // Unsafe characters for Windows/OS launcher must fail is_safe_http_url.
        assert!(!is_safe_http_url("https://example.com/\"bad\""));
    }

    #[test]
    fn split_two_byte_utf8_before_ascii_never_drops_following_byte() {
        let palette = TerminalPalette::default();
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(40, 6), false, |_| {});
        // Exact boundary that triggers upstream vte::Parser::advance_partial_utf8 drop:
        // 2-byte UTF-8 'å' (0xC3 0xA5) split across chunks, followed immediately by ASCII ' '
        // and another 2-byte UTF-8 'ä' (0xC3 0xA4).
        handle.feed(&[0xC3]);
        handle.feed(&[0xA5, b' ', 0xC3, 0xA4]);
        let snap = term.snapshot(&palette);
        let cells: Vec<(u16, char)> = snap.row_cells(0).iter().map(|c| (c.col, c.ch)).collect();
        assert_eq!(cells, vec![(0, 'å'), (2, 'ä')]);
        term.close();
    }

    #[test]
    fn rtl_bidi_reordering_preserves_multi_column_table_separation() {
        let palette = TerminalPalette::default();
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(40, 6), false, |_| {});
        handle.feed_chunked("שלום עולם\r\nאב          גד".as_bytes(), 7);
        let snap = term.snapshot(&palette);
        let r0: Vec<(u16, char)> = snap.row_cells(0).iter().map(|c| (c.col, c.ch)).collect();
        let r1: Vec<(u16, char)> = snap.row_cells(1).iter().map(|c| (c.col, c.ch)).collect();
        // Row 0: single-space sentence mirrors cleanly with space gap at col 4.
        assert_eq!(
            r0,
            vec![
                (0, 'ם'),
                (1, 'ל'),
                (2, 'ו'),
                (3, 'ע'),
                (5, 'ם'),
                (6, 'ו'),
                (7, 'ל'),
                (8, 'ש')
            ]
        );
        // Row 1: separate columns stay in cols 0..=1 and 12..=13 (never swapped across the table).
        assert_eq!(r1, vec![(0, 'ב'), (1, 'א'), (12, 'ד'), (13, 'ג')]);
        term.close();
    }

    #[test]
    fn select_all_and_scroll_to_top_cover_full_scrollback_buffer() {
        let palette = TerminalPalette::default();
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(30, 4), false, |_| {});
        for i in 1..=8 {
            handle.feed(format!("line-{i}\r\n").as_bytes());
        }
        term.scroll_to_top();
        let top_snap = term.snapshot(&palette);
        assert!(top_snap.display_offset > 0);
        term.scroll_to_bottom();
        let bot_snap = term.snapshot(&palette);
        assert_eq!(bot_snap.display_offset, 0);

        term.select_all();
        assert!(term.has_selection());
        let text = term.selection_text().expect("select_all produces text");
        assert!(text.contains("line-1"));
        assert!(text.contains("line-8"));
        term.clear_selection();
        assert!(!term.has_selection());
        term.close();
    }

    #[test]
    fn chunk_has_visible_output_ignores_control_only_frames_and_detects_real_text() {
        // Pure cursor hide/show, positioning, OSC title, OSC 7 CWD, whitespace, and BEL.
        assert!(!chunk_has_visible_output(b""));
        assert!(!chunk_has_visible_output(b"   \r\n\t"));
        assert!(!chunk_has_visible_output(b"\x1b[?25l\x1b[1;1H\x1b[?25h"));
        assert!(!chunk_has_visible_output(b"\x1b]0;gpu_worker\x07\x1b]9;9;C:\\Users\\a\x1b\\"));
        assert!(!chunk_has_visible_output(b"\x1b(B\x1b[0m\x1b[?2026h\x1b[?2026l"));

        // Actual visible ASCII or UTF-8 text outside escape sequences.
        assert!(chunk_has_visible_output(b"\x1b[32mOK\x1b[0m"));
        assert!(chunk_has_visible_output("✓ done\r\n".as_bytes()));
    }

    #[test]
    fn ui_options_and_scroll_emit_wakeup_without_false_output_activity() {
        let events: Arc<Mutex<Vec<TerminalEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&events);
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(40, 10), false, move |ev| {
            sink_events.lock().push(ev);
        });

        term.set_minimum_contrast(4.5);
        term.set_cursor_shape(CursorShape::Beam);
        term.scroll_to_bottom();
        {
            let recorded = events.lock();
            assert!(
                !recorded
                    .iter()
                    .any(|e| matches!(e, TerminalEvent::OutputActivity)),
                "local UI/option wakeups must not emit OutputActivity"
            );
        }

        // Control-only PTY chunk also does not emit OutputActivity.
        handle.feed(b"\x1b[?25l\x1b[1;1H\x1b[?25h");
        assert!(
            !events
                .lock()
                .iter()
                .any(|e| matches!(e, TerminalEvent::OutputActivity))
        );

        // Real visible PTY output DOES emit OutputActivity.
        handle.feed(b"build finished\r\n");
        assert!(
            events
                .lock()
                .iter()
                .any(|e| matches!(e, TerminalEvent::OutputActivity))
        );
        term.close();
    }

    #[test]
    fn osc7770_inline_file_drop_requires_bracketed_paste_and_auto_resets() {
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(80, 24), false, |_| {});

        // Disabled by default.
        assert_eq!(term.active_file_drop_policy(), FileDropPolicy::Disabled);

        // Opt-in without Bracketed Paste (`?2004h`) stays gated off.
        handle.feed(b"\x1b]7770;file-drop=application/x-bittorrent\x07");
        assert_eq!(term.active_file_drop_policy(), FileDropPolicy::Disabled);

        // Once the TUI enables Bracketed Paste (`?2004h`), the policy becomes active.
        handle.feed(b"\x1b[?2004h");
        assert_eq!(
            term.active_file_drop_policy(),
            FileDropPolicy::AllowMimes(vec!["application/x-bittorrent".to_string()])
        );

        // Streaming a Data URI payload wraps it in Bracketed Paste markers.
        let uri = encode_inline_file_drop_data_uri(
            "Ubuntu 24.04.torrent",
            "application/x-bittorrent",
            b"d8:announce1:xe",
        );
        assert!(term.send_inline_file_drop_payload(uri.clone()));
        assert_eq!(
            handle.take_replies(),
            format!("\x1b[200~{uri}\x1b[201~").into_bytes()
        );

        // Returning to a primary-screen shell prompt (`OSC 133;A`) auto-clears the policy.
        handle.feed(b"\x1b]133;A\x07");
        assert_eq!(term.active_file_drop_policy(), FileDropPolicy::Disabled);

        // Re-enable in alt-screen, then leaving alt-screen (`?1049l`) auto-clears it.
        handle.feed(b"\x1b[?1049h\x1b]7770;file-drop=application/x-bittorrent\x07");
        assert!(term.active_file_drop_policy().is_enabled());
        handle.feed(b"\x1b[?1049l");
        assert_eq!(term.active_file_drop_policy(), FileDropPolicy::Disabled);

        term.close();
    }
}
