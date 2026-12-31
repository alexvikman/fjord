//! Lightweight streaming escape-sequence scanner for modern terminal protocol extensions:
//! - DEC mode 2026 (`CSI ? 2026 h/l` & `DECRQM`) synchronized rendering
//! - DEC mode 2027 (`CSI ? 2027 h/l` & `DECRQM`) Unicode Core grapheme clustering
//! - DEC mode 2031 (`CSI ? 2031 h/l`, `DECRQM`, `CSI ? 996 n`) light/dark color scheme reporting
//! - DEC mode 2048 (`CSI ? 2048 h/l`, `DECRQM`, `CSI 48 ; ... t`) in-band window resize reporting
//! - XTGETTCAP (`DCS + q <hex-cap> ST`) terminfo capability queries
//! - OSC 7 (`file://host/path`) current working directory tracking with RFC 8089 host validation
//! - OSC 133 (`A/B/C/D`) semantic shell prompt & command marks

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use fjord_ssh::SessionSize;
use parking_lot::Mutex;

/// Upper bound on how long a synchronized output frame (`DEC 2026`) may defer UI wakeups,
/// ensuring a buggy or stalled remote application can never freeze terminal rendering.
const SYNC_OUTPUT_MAX_DURATION: Duration = Duration::from_millis(150);

/// Short implicit synchronized-frame window for transient cursor hide/show redraws
/// (`CSI ? 25 l` ... redraw ... `CSI ? 25 h`), which Windows ConPTY, PowerShell PSReadLine,
/// and terminal progress bars emit across separate pipe writes. Holding intermediate torn
/// frames prevents cursor flicker without delaying intentional hidden cursors.
const DECTCEM_SYNC_WINDOW: Duration = if cfg!(windows) {
    Duration::from_millis(32)
} else {
    Duration::from_millis(20)
};

/// Trailing quiet window for in-place redraw sequences (e.g. `CSI A/H/K/J` or bare `\r`
/// without `\n`) that ConPTY and CLI progress bars split across back-to-back pipe reads.
const REDRAW_COALESCE_QUIET: Duration = if cfg!(windows) {
    Duration::from_millis(16)
} else {
    Duration::from_millis(8)
};

/// Hard cap on how long same-row/in-place redraw coalescing may defer a frame during
/// continuous output so live progress animations always remain responsive.
const REDRAW_COALESCE_MAX: Duration = if cfg!(windows) {
    Duration::from_millis(48)
} else {
    Duration::from_millis(24)
};

/// Trailing quiet window when a primary-screen redraw moves the cursor *upward* above its
/// resting row (e.g. Docker BuildKit / CLI progress spinners repainting rows above the bottom
/// line while ConPTY flushes intermediate `VtEngine` ticks wrapped in `CSI ? 25 l ... ? 25 h`).
const UPWARD_JUMP_QUIET: Duration = if cfg!(windows) {
    Duration::from_millis(36)
} else {
    Duration::from_millis(16)
};

/// Hard cap on upward-jump deferral so intentional upward cursor moves (e.g. multi-line prompt
/// editing) still appear promptly while multi-chunk progress redraws coalesce atomically.
const UPWARD_JUMP_MAX: Duration = if cfg!(windows) {
    Duration::from_millis(96)
} else {
    Duration::from_millis(48)
};

/// Brief settle window after the cursor returns to (or passes) its pre-jump resting row so
/// an immediately following line write lands in the same frame.
const RETURN_SETTLE_DELAY: Duration = if cfg!(windows) {
    Duration::from_millis(8)
} else {
    Duration::from_millis(0)
};

/// Maximum parameter buffer length for CSI sequences inspected by the interceptor.
const MAX_CSI_BUF: usize = 32;

/// Maximum payload length for OSC sequences inspected by the interceptor.
const MAX_OSC_BUF: usize = 4096;

/// Maximum payload length for `OSC 1337;File=...` inline image sequences (16 MiB).
const MAX_OSC_INLINE_IMAGE_BUF: usize = 16 * 1024 * 1024;

/// Maximum payload length for general DCS sequences (e.g. `XTGETTCAP`).
const MAX_DCS_BUF: usize = 512;

/// Maximum payload length for DEC Sixel DCS sequences (`DCS P1;P2;P3 q <data> ST`, 16 MiB).
const MAX_SIXEL_DCS_BUF: usize = 16 * 1024 * 1024;

/// Maximum single APC G graphics chunk size (4 MiB).
const MAX_APC_BUF: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanState {
    Ground,
    Esc,
    EscHash,
    EscIntermediate,
    Csi,
    Osc,
    OscEsc,
    OscDrop,
    OscDropEsc,
    Dcs,
    DcsEsc,
    DcsDrop,
    DcsDropEsc,
    ApcStart,
    ApcG,
    ApcEsc,
    ApcDrop,
    ApcDropEsc,
    SosPm,
    SosPmEsc,
}

#[inline]
fn find_osc_stop(slice: &[u8]) -> usize {
    let stop = memchr::memchr3(0x07, 0x1b, 0x18, slice);
    match stop {
        Some(pos) => memchr::memchr(0x1a, &slice[..pos]).unwrap_or(pos),
        None => memchr::memchr(0x1a, slice).unwrap_or(slice.len()),
    }
}

#[inline]
fn find_st_stop(slice: &[u8]) -> usize {
    memchr::memchr3(0x1b, 0x18, 0x1a, slice).unwrap_or(slice.len())
}

/// Maximum single dropped file size encoded inline for `OSC 7770` file-drop (20 MiB).
pub const MAX_INLINE_FILE_DROP_BYTES: usize = 20 * 1024 * 1024;

/// Maximum combined raw bytes encoded across a multi-file `OSC 7770` drop batch (40 MiB).
pub const MAX_INLINE_FILE_DROP_TOTAL_BYTES: usize = 40 * 1024 * 1024;

/// Maximum number of dropped files processed in a single `OSC 7770` drop batch.
pub const MAX_INLINE_FILE_DROP_COUNT: usize = 32;

/// Opt-in inline file-drop policy negotiated by a TUI application via `OSC 7770;file-drop=<filter>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FileDropPolicy {
    /// Inline file drops are disabled; normal shell path pasting applies.
    #[default]
    Disabled,
    /// Accept dropped local regular files whose inferred MIME type matches any normalized entry
    /// (exact MIME such as `"application/x-bittorrent"`, type wildcard such as `"image/*"`,
    /// or `"*/*"`).
    AllowMimes(Vec<String>),
}

impl FileDropPolicy {
    /// Returns `true` when inline file drops are enabled for at least one MIME filter.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::AllowMimes(mimes) if !mimes.is_empty())
    }

    /// Returns the resolved MIME type for `path` if it matches this policy, or `None` when
    /// `path` should not be sent inline.
    pub fn match_path(&self, path: &Path) -> Option<&'static str> {
        let Self::AllowMimes(allowed) = self else {
            return None;
        };
        if allowed.is_empty() {
            return None;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let inferred = ext.as_deref().and_then(mime_for_extension);
        let candidate = inferred.unwrap_or("application/octet-stream");
        let (cand_type, _) = candidate.split_once('/').unwrap_or((candidate, ""));

        for rule in allowed {
            if rule == "*/*" {
                return Some(candidate);
            }
            if let Some(prefix) = rule.strip_suffix("/*") {
                if inferred.is_some() && prefix == cand_type {
                    return Some(candidate);
                }
            } else if inferred.is_some() && rule == candidate {
                return Some(candidate);
            }
        }
        None
    }
}

/// Prepared batch of Data URIs ready to stream via Bracketed Paste for an `OSC 7770` file drop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InlineFileDropBatch {
    /// Formatted `data:<mime>;name=<percent-encoded>;base64,<data>` URIs.
    pub uris: Vec<String>,
    /// Total raw file bytes included in `uris`.
    pub total_bytes: usize,
    /// Number of matching files skipped because they exceeded the size limit.
    pub oversized_count: usize,
    /// Number of matching paths skipped because they were not readable non-empty regular files.
    pub skipped_count: usize,
}

fn mime_for_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "torrent" => Some("application/x-bittorrent"),
        "json" => Some("application/json"),
        "yaml" | "yml" => Some("application/yaml"),
        "toml" => Some("application/toml"),
        "xml" => Some("application/xml"),
        "csv" => Some("text/csv"),
        "md" | "markdown" => Some("text/markdown"),
        "txt" | "log" => Some("text/plain"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "gz" | "gzip" => Some("application/gzip"),
        _ => None,
    }
}

/// Percent-encode a filename (RFC 3986 unreserved characters pass through unchanged).
pub fn percent_encode_filename(name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(name.len() + 8);
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Encode raw file bytes and basename as a single `OSC 7770` Data URI line.
pub fn encode_inline_file_drop_data_uri(filename: &str, mime: &str, bytes: &[u8]) -> String {
    let encoded_name = percent_encode_filename(filename);
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("data:{mime};name={encoded_name};base64,{b64}")
}

/// Safely read regular local files matching `policy` with bounded I/O and encode them into
/// `data:<mime>;name=<basename>;base64,<bytes>` URIs. Intended to run off the UI thread.
pub fn prepare_inline_file_drops(
    paths: &[PathBuf],
    policy: &FileDropPolicy,
    max_file_bytes: usize,
) -> InlineFileDropBatch {
    let mut batch = InlineFileDropBatch::default();
    if !policy.is_enabled() || max_file_bytes == 0 {
        return batch;
    }
    let per_file_cap = max_file_bytes.min(MAX_INLINE_FILE_DROP_BYTES);

    for path in paths.iter().take(MAX_INLINE_FILE_DROP_COUNT) {
        let Some(mime) = policy.match_path(path) else {
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            batch.skipped_count += 1;
            continue;
        };
        // Only read regular files (never symlinks, directories, FIFOs, or device nodes).
        if !meta.file_type().is_file() {
            batch.skipped_count += 1;
            continue;
        }
        if meta.len() == 0 {
            batch.skipped_count += 1;
            continue;
        }
        if meta.len() > per_file_cap as u64 {
            batch.oversized_count += 1;
            continue;
        }
        let Ok(file) = std::fs::File::open(path) else {
            batch.skipped_count += 1;
            continue;
        };
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(per_file_cap));
        if file
            .take((per_file_cap as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
        {
            batch.skipped_count += 1;
            continue;
        }
        if bytes.is_empty() {
            batch.skipped_count += 1;
            continue;
        }
        if bytes.len() > per_file_cap
            || batch.total_bytes.saturating_add(bytes.len()) > MAX_INLINE_FILE_DROP_TOTAL_BYTES
        {
            batch.oversized_count += 1;
            continue;
        }
        let Some(raw_name) = path.file_name().map(|n| n.to_string_lossy()) else {
            batch.skipped_count += 1;
            continue;
        };
        let clean_name: String = raw_name
            .chars()
            .filter(|c| !c.is_control() && *c != '\0')
            .take(255)
            .collect();
        if clean_name.is_empty() {
            batch.skipped_count += 1;
            continue;
        }
        batch.total_bytes += bytes.len();
        batch
            .uris
            .push(encode_inline_file_drop_data_uri(&clean_name, mime, &bytes));
    }

    batch
}

fn parse_osc7770_file_drop(body: &str) -> Option<FileDropPolicy> {
    let mut parsed: Option<FileDropPolicy> = None;
    for directive in body.split(';').take(16) {
        let Some((key, val)) = directive.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("file-drop") {
            continue;
        }
        let trimmed = val.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("false")
        {
            parsed = Some(FileDropPolicy::Disabled);
            continue;
        }
        let mut mimes = Vec::new();
        for token in trimmed.split(',').take(16) {
            let norm = token.trim().to_ascii_lowercase();
            if norm.is_empty() || norm.len() > 128 {
                continue;
            }
            if norm == "*" || norm == "*/*" {
                if !mimes.iter().any(|m| m == "*/*") {
                    mimes.push("*/*".to_string());
                }
                continue;
            }
            let Some((ty, sub)) = norm.split_once('/') else {
                continue;
            };
            let valid_part = |s: &str, allow_star: bool| {
                if allow_star && s == "*" {
                    return true;
                }
                !s.is_empty()
                    && s.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'-' | b'.' | b'+' | b'_')
                    })
            };
            if valid_part(ty, false) && valid_part(sub, true) && !mimes.contains(&norm) {
                mimes.push(norm);
            }
        }
        if !mimes.is_empty() {
            parsed = Some(FileDropPolicy::AllowMimes(mimes));
        }
    }
    parsed
}

/// Progress bar state reported via `OSC 9;4;<state>[;<progress>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressState {
    #[default]
    None,
    /// Determinate progress (`0..=100`).
    Normal(u8),
    /// Error progress (`0..=100`).
    Error(u8),
    /// Indeterminate / pulsing progress bar.
    Indeterminate,
    /// Paused progress (`0..=100`).
    Paused(u8),
}

/// Desktop notification reported via `OSC 9;<message>` or `OSC 777;notify;<title>;<body>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalNotification {
    pub title: Option<String>,
    pub body: String,
}

/// Semantic shell integration event parsed from `OSC 133`, annotated with the number of
/// Ground-state newlines seen earlier in the same chunk so line numbers remain exact even when
/// `133;C`, command output, and `133;D` arrive in a single PTY read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromptMarkEvent {
    /// `OSC 133;A` — prompt start.
    PromptStart { newlines_before: usize },
    /// `OSC 133;C` — command execution started.
    CommandStart { newlines_before: usize },
    /// `OSC 133;D[;<exit_code>]` — command finished with optional exit status.
    CommandEnd {
        exit_code: Option<i32>,
        newlines_before: usize,
    },
}

/// Complete DEC Sixel DCS payload captured with the active Sixel display modes at that point in the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SixelCommand {
    pub payload: Vec<u8>,
    /// `DECSDM` (`CSI ? 80 h`): place at `(0, 0)` without scrolling.
    pub display_mode: bool,
    /// DEC mode `?8452 h`: leave cursor to the right of the placed graphic instead of advancing below.
    pub cursor_right: bool,
}

/// Complete `APC G` inline graphics command payload (`ESC _ G <payload> ESC \`).
///
/// When the entire sequence fits inside the incoming chunk, borrows `(start, end)` directly into
/// `chunk` with zero heap allocations or byte copies; cross-chunk sequences assemble into `Owned`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApcCommand {
    Borrowed(usize, usize),
    Owned(Vec<u8>),
}

impl ApcCommand {
    #[inline]
    pub(crate) fn as_bytes<'a>(&'a self, chunk: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Borrowed(start, end) => &chunk[*start..*end],
            Self::Owned(buf) => buf.as_slice(),
        }
    }
}

/// Result produced after scanning one incoming PTY/SSH byte chunk.
#[derive(Debug, Default)]
pub(crate) struct ScanOutcome {
    /// Replies to write back to the PTY/SSH transport (e.g. `DECRQM` / `CSI ? 997 n` responses).
    pub replies: Vec<Vec<u8>>,
    /// True when the terminal is currently inside an active, non-expired `DEC 2026` or transient
    /// `DECTCEM` (`CSI ? 25 l`) sync block and intermediate UI wakeups should be suppressed.
    pub suppress_wakeup: bool,
    /// When `suppress_wakeup` is true, the remaining watchdog duration after which the UI should
    /// still flush if the sync/cursor-hide block has not ended.
    pub defer_wakeup_for: Option<Duration>,
    /// True if a `DEC 2026` or cross-chunk `DECTCEM` sync block ended during this chunk (force immediate UI flush).
    pub sync_ended: bool,
    /// True if this chunk contained cursor-reposition / line-erase / bare-CR redraw sequences.
    pub(crate) had_redraw_csi: bool,
    /// True if this chunk cleared the full display (`CSI 2 J` / `CSI 3 J`).
    pub(crate) had_full_clear: bool,
    /// True if this chunk erased scrollback history (`CSI 3 J`).
    pub(crate) had_erase_scrollback: bool,
    /// True if this chunk contained a full VT reset (`RIS`, `ESC c`).
    pub(crate) had_ris_reset: bool,
    /// True if this chunk entered/touched an OSC sequence or ended mid-`ESC`, so `OscLengthGuard` must inspect it.
    pub(crate) has_osc: bool,
    /// True if this chunk entered/touched an APC/SOS/PM sequence so `OscLengthGuard` can skip its payload before `vte`.
    pub(crate) has_apc: bool,
    /// True if this chunk entered/touched a DCS sequence so `OscLengthGuard` can skip ignored DCS bodies before `vte`.
    pub(crate) has_dcs: bool,
    /// True if this chunk started and ended in `Ground` and contained strictly sequences that
    /// `vte` ignores or aborts (`APC G` graphics and/or oversized ignored OSCs), allowing `vte`
    /// and `OscLengthGuard` to be skipped in a single SIMD pass.
    pub(crate) skip_vte_entirely: bool,
    /// True if this chunk contained an inline conformance sequence (`DECSTR`/`DECRQSS`/`DECSCA`/
    /// `DECSEL`/`DECSED`/`DECSLRM`/`DECIC`/`DECDC`/`DECDWL`/`DECDHL`/VT420 rect op)
    /// or ended inside an incomplete control sequence, so `InlineExtState` must inspect it.
    pub(crate) has_inline_ext: bool,
    /// Total Ground-state `\n` bytes observed in this chunk (for exact intra-chunk `OSC 133` lines).
    pub(crate) total_newlines: usize,
    /// Updated local current working directory from `OSC 7`, if reported in this chunk.
    pub cwd: Option<PathBuf>,
    /// Semantic prompt/command events from `OSC 133` observed in this chunk.
    pub prompt_events: Vec<PromptMarkEvent>,
    /// Complete `APC G` inline graphics command payloads (`ESC _ G <payload> ESC \`).
    pub graphics_commands: Vec<ApcCommand>,
    /// Complete `OSC 1337;File=...` inline image payloads (`<args>:<base64>`).
    pub inline_image_commands: Vec<Vec<u8>>,
    /// Complete DEC Sixel DCS commands with active `?80`/`?8452` flags.
    pub sixel_commands: Vec<SixelCommand>,
    /// Updated tab progress state from `OSC 9;4`.
    pub progress: Option<ProgressState>,
    /// Desktop notifications emitted via `OSC 9` / `OSC 777`.
    pub notifications: Vec<TerminalNotification>,
    /// Updated inline file-drop policy from `OSC 7770;file-drop=...` (or reset to `Disabled`).
    pub file_drop_policy: Option<FileDropPolicy>,
}

/// Format a DEC 2031 / CSI ? 997 n color scheme notification (`1` = dark, `2` = light).
pub(crate) fn format_color_scheme_report(is_dark: bool) -> &'static [u8] {
    if is_dark {
        b"\x1b[?997;1n"
    } else {
        b"\x1b[?997;2n"
    }
}

/// Format a DEC 2048 in-band window resize notification:
/// `CSI 48 ; rows ; cols ; height_px ; width_px t`.
pub(crate) fn format_in_band_resize_report(size: SessionSize) -> Vec<u8> {
    format!(
        "\x1b[48;{};{};{};{}t",
        size.rows, size.cols, size.pixel_height, size.pixel_width
    )
    .into_bytes()
}

/// In-progress multi-chunk `OSC 99` desktop notification assembly.
#[derive(Debug, Default)]
struct PendingOsc99 {
    id: String,
    title: String,
    body: String,
}

/// Stateful byte-stream scanner that handles escape sequences split across arbitrary read chunks.
pub(crate) struct ProtocolInterceptor {
    state: ScanState,
    csi_buf: Vec<u8>,
    csi_overflow: bool,
    osc_buf: Vec<u8>,
    osc_limit: usize,
    osc_limit_checked: bool,
    dcs_buf: Vec<u8>,
    dcs_limit: usize,
    dcs_limit_checked: bool,
    apc_buf: Vec<u8>,
    sync_active: bool,
    sync_started_at: Option<Instant>,
    unicode_core_mode: bool,
    declrmm: bool,
    sixel_display_mode: bool,
    sixel_cursor_right: bool,
    cursor_hidden: bool,
    dectcem_hidden_at: Option<Instant>,
    dectcem_hidden_in_chunk: bool,
    dectcem_shown_in_chunk: bool,
    redraw_coalesce_started_at: Option<Instant>,
    redraw_coalesce_until: Option<Instant>,
    redraw_coalesce_cap: Option<Instant>,
    redraw_return_row: Option<i32>,
    color_scheme_reporting: Arc<AtomicBool>,
    is_dark_theme: Arc<AtomicBool>,
    in_band_resize_reporting: Arc<AtomicBool>,
    reverse_video: Arc<AtomicBool>,
    modify_other_keys: Arc<AtomicU8>,
    size: Arc<Mutex<SessionSize>>,
    notif_tokens: u8,
    notif_last_refill: Instant,
    pending_osc99: Option<PendingOsc99>,
    allow_local_cwd: bool,
}

impl ProtocolInterceptor {
    #[cfg(test)]
    pub(crate) fn new(
        color_scheme_reporting: Arc<AtomicBool>,
        is_dark_theme: Arc<AtomicBool>,
        in_band_resize_reporting: Arc<AtomicBool>,
        modify_other_keys: Arc<AtomicU8>,
        size: Arc<Mutex<SessionSize>>,
    ) -> Self {
        Self::with_local_cwd(
            color_scheme_reporting,
            is_dark_theme,
            in_band_resize_reporting,
            Arc::new(AtomicBool::new(false)),
            modify_other_keys,
            size,
            true,
        )
    }

    pub(crate) fn with_local_cwd(
        color_scheme_reporting: Arc<AtomicBool>,
        is_dark_theme: Arc<AtomicBool>,
        in_band_resize_reporting: Arc<AtomicBool>,
        reverse_video: Arc<AtomicBool>,
        modify_other_keys: Arc<AtomicU8>,
        size: Arc<Mutex<SessionSize>>,
        allow_local_cwd: bool,
    ) -> Self {
        Self {
            state: ScanState::Ground,
            csi_buf: Vec::with_capacity(MAX_CSI_BUF),
            csi_overflow: false,
            osc_buf: Vec::with_capacity(256),
            osc_limit: MAX_OSC_BUF,
            osc_limit_checked: false,
            dcs_buf: Vec::with_capacity(64),
            dcs_limit: MAX_DCS_BUF,
            dcs_limit_checked: false,
            apc_buf: Vec::new(),
            sync_active: false,
            sync_started_at: None,
            unicode_core_mode: false,
            declrmm: false,
            sixel_display_mode: false,
            sixel_cursor_right: false,
            cursor_hidden: false,
            dectcem_hidden_at: None,
            dectcem_hidden_in_chunk: false,
            dectcem_shown_in_chunk: false,
            redraw_coalesce_started_at: None,
            redraw_coalesce_until: None,
            redraw_coalesce_cap: None,
            redraw_return_row: None,
            color_scheme_reporting,
            is_dark_theme,
            in_band_resize_reporting,
            reverse_video,
            modify_other_keys,
            size,
            notif_tokens: 4,
            notif_last_refill: Instant::now(),
            pending_osc99: None,
            allow_local_cwd,
        }
    }

    fn take_notification_token(&mut self, now: Instant) -> bool {
        let elapsed_ms = now.saturating_duration_since(self.notif_last_refill).as_millis();
        let refill = (elapsed_ms / 500) as u8;
        if refill > 0 {
            self.notif_tokens = self.notif_tokens.saturating_add(refill).min(4);
            self.notif_last_refill = now;
        }
        if self.notif_tokens > 0 {
            self.notif_tokens -= 1;
            true
        } else {
            false
        }
    }

    /// Returns the remaining sync watchdog delay if an explicit `DEC 2026` block or a transient
    /// `DECTCEM` (`CSI ? 25 l`) hide window is currently suppressing intermediate wakeups.
    pub(crate) fn sync_defer_remaining(&mut self, now: Instant) -> Option<Duration> {
        if self.sync_active {
            if let Some(started) = self.sync_started_at {
                let elapsed = now.saturating_duration_since(started);
                if elapsed < SYNC_OUTPUT_MAX_DURATION {
                    return Some(SYNC_OUTPUT_MAX_DURATION - elapsed);
                }
            }
            self.sync_active = false;
            self.sync_started_at = None;
        }
        if self.cursor_hidden
            && let Some(started) = self.dectcem_hidden_at
        {
            let elapsed = now.saturating_duration_since(started);
            if elapsed < DECTCEM_SYNC_WINDOW {
                return Some(DECTCEM_SYNC_WINDOW - elapsed);
            }
            // Watchdog expired: cursor remains intentionally hidden, so stop deferring
            // subsequent frames until cursor becomes visible and hides again.
            self.dectcem_hidden_at = None;
        }
        if let Some(until) = self.redraw_coalesce_until {
            let effective_until = match self.redraw_coalesce_cap {
                Some(cap) => until.min(cap),
                None => until,
            };
            if now < effective_until {
                return Some(effective_until.saturating_duration_since(now));
            }
            self.clear_redraw_coalesce();
        }
        None
    }

    fn arm_redraw_coalesce(&mut self, now: Instant, quiet: Duration, max_cap: Duration) {
        let started = match (self.redraw_coalesce_started_at, self.redraw_coalesce_cap) {
            (Some(started), Some(cap)) if now < cap => started,
            _ => now,
        };
        let cap = match self.redraw_coalesce_cap {
            Some(existing) if now < existing => existing.max(started + max_cap),
            _ => started + max_cap,
        };
        let target = (now + quiet).min(cap);
        self.redraw_coalesce_started_at = Some(started);
        self.redraw_coalesce_cap = Some(cap);
        self.redraw_coalesce_until = Some(match self.redraw_coalesce_until {
            Some(prev) if prev > target => prev.min(cap),
            _ => target,
        });
    }

    fn clear_redraw_coalesce(&mut self) {
        self.redraw_coalesce_started_at = None;
        self.redraw_coalesce_until = None;
        self.redraw_coalesce_cap = None;
        self.redraw_return_row = None;
    }

    #[inline]
    pub(crate) fn is_ground(&self) -> bool {
        self.state == ScanState::Ground
    }

    fn enter_after_esc(&mut self, b: u8, outcome: &mut ScanOutcome) {
        if b == b'[' {
            self.csi_buf.clear();
            self.csi_overflow = false;
            self.state = ScanState::Csi;
        } else if b == b']' {
            outcome.has_osc = true;
            self.reset_osc_buf();
            self.state = ScanState::Osc;
        } else if b == b'P' {
            outcome.has_dcs = true;
            self.reset_dcs_buf();
            self.state = ScanState::Dcs;
        } else if b == b'_' {
            outcome.has_apc = true;
            self.state = ScanState::ApcStart;
        } else if b == b'^' || b == b'X' {
            outcome.has_apc = true;
            self.state = ScanState::SosPm;
        } else if b == b'#' {
            self.state = ScanState::EscHash;
        } else if b == 0x1b {
            self.state = ScanState::Esc;
        } else if (0x20..=0x2f).contains(&b) {
            self.state = ScanState::EscIntermediate;
        } else {
            self.state = ScanState::Ground;
        }
    }

    /// Scan an incoming PTY/SSH output chunk.
    ///
    /// Fast path: when in `Ground` state and the chunk contains no `ESC` (`0x1b`), this returns
    /// in a single slice scan with zero allocations. Raw 8-bit C1 bytes (`0x80..=0x9F`) are not
    /// treated as control introducers because the terminal stream is UTF-8, where those bytes
    /// occur routinely as multi-byte continuation bytes (e.g. emojis and Cyrillic/Unicode text).
    pub(crate) fn scan(&mut self, chunk: &[u8]) -> ScanOutcome {
        let mut outcome = ScanOutcome::default();
        self.dectcem_hidden_in_chunk = false;
        self.dectcem_shown_in_chunk = false;

        if self.state == ScanState::Ground && memchr::memchr(0x1b, chunk).is_none() {
            // No ESC in this chunk -> zero OSC 133 prompt marks, so we only need to check for a
            // bare CR without any LF (progress-bar overwrite coalescing).
            if memchr::memchr(b'\n', chunk).is_none() && memchr::memchr(b'\r', chunk).is_some() {
                let now = Instant::now();
                outcome.had_redraw_csi = true;
                self.arm_redraw_coalesce(now, REDRAW_COALESCE_QUIET, REDRAW_COALESCE_MAX);
                if let Some(delay) = self.sync_defer_remaining(now) {
                    outcome.suppress_wakeup = true;
                    outcome.defer_wakeup_for = Some(delay);
                }
            } else if self.sync_active
                || self.dectcem_hidden_at.is_some()
                || self.redraw_coalesce_until.is_some()
            {
                let now = Instant::now();
                if let Some(delay) = self.sync_defer_remaining(now) {
                    outcome.suppress_wakeup = true;
                    outcome.defer_wakeup_for = Some(delay);
                }
            }
            return outcome;
        }

        let now = Instant::now();
        if matches!(
            self.state,
            ScanState::Osc | ScanState::OscEsc | ScanState::OscDrop | ScanState::OscDropEsc
        ) {
            outcome.has_osc = true;
        }
        if matches!(
            self.state,
            ScanState::ApcStart
                | ScanState::ApcG
                | ScanState::ApcEsc
                | ScanState::ApcDrop
                | ScanState::ApcDropEsc
                | ScanState::SosPm
                | ScanState::SosPmEsc
        ) {
            outcome.has_apc = true;
        }
        if matches!(
            self.state,
            ScanState::Dcs | ScanState::DcsEsc | ScanState::DcsDrop | ScanState::DcsDropEsc
        ) {
            outcome.has_dcs = true;
        }

        let mut only_skip_vte = self.state == ScanState::Ground && !chunk.is_empty();
        let mut saw_skip_vte_seq = false;
        let mut saw_ground_cr = false;
        let mut saw_redraw_csi = false;
        let mut idx = 0usize;
        while idx < chunk.len() {
            // SIMD fast-skip over plain Ground text between ESC / CR / LF bytes.
            if self.state == ScanState::Ground {
                let Some(rel) = memchr::memchr3(0x1b, b'\n', b'\r', &chunk[idx..]) else {
                    only_skip_vte = false;
                    break;
                };
                if rel > 0 {
                    only_skip_vte = false;
                }
                idx += rel;
                match chunk[idx] {
                    0x1b => {
                        if idx + 2 < chunk.len() {
                            match chunk[idx + 1] {
                                // Inline hot CSI fast path: parse complete `ESC [ <params> <final>`
                                // in one step without bouncing through `Esc -> Csi -> Ground`.
                                b'[' => {
                                    only_skip_vte = false;
                                    let start = idx + 2;
                                    let mut p = start;
                                    while p < chunk.len() && (0x20..=0x3f).contains(&chunk[p]) {
                                        p += 1;
                                    }
                                    if p < chunk.len() && (0x40..=0x7e).contains(&chunk[p]) {
                                        let params = &chunk[start..p];
                                        let final_byte = chunk[p];
                                        idx = p + 1;
                                        if params.len() <= MAX_CSI_BUF
                                            && ((!matches!(
                                                final_byte,
                                                b'm' | b'K' | b'C' | b'D' | b'G'
                                            )) || params
                                                .first()
                                                .is_some_and(|&c| c == b'>' || c == b'?'))
                                        {
                                            self.handle_csi_slice(
                                                params,
                                                final_byte,
                                                now,
                                                &mut outcome,
                                                &mut saw_redraw_csi,
                                            );
                                        }
                                        continue;
                                    }
                                }
                                // Inline zero-copy `APC G` fast path: borrow `&chunk[s..e]` directly
                                // with zero heap allocations or byte copies.
                                b'_' if chunk[idx + 2] == b'G' => {
                                    let payload_start = idx + 3;
                                    let stop = find_st_stop(&chunk[payload_start..]);
                                    let payload_end = payload_start + stop;
                                    if payload_end + 1 < chunk.len()
                                        && chunk[payload_end] == 0x1b
                                        && chunk[payload_end + 1] == b'\\'
                                    {
                                        outcome.has_apc = true;
                                        saw_skip_vte_seq = true;
                                        if stop <= MAX_APC_BUF {
                                            outcome.graphics_commands.push(ApcCommand::Borrowed(
                                                payload_start,
                                                payload_end,
                                            ));
                                        }
                                        idx = payload_end + 2;
                                        continue;
                                    }
                                }
                                // Inline fast path for complete oversized non-clipboard/non-hyperlink
                                // OSCs (`> 1024` bytes) that neither `ProtocolInterceptor` nor `vte`
                                // retains (mirroring `OscLengthGuard`'s abort limit in a single SIMD pass).
                                b']' => {
                                    let osc_start = idx + 2;
                                    let prefix = &chunk[osc_start..(osc_start + 6).min(chunk.len())];
                                    let is_protocol_osc = prefix.starts_with(b"7;")
                                        || prefix.starts_with(b"9;")
                                        || prefix.starts_with(b"99;")
                                        || prefix.starts_with(b"133;")
                                        || prefix.starts_with(b"777;")
                                        || prefix.starts_with(b"1337;");
                                    let is_large_vte_osc =
                                        prefix.starts_with(b"52;") || prefix.starts_with(b"8;");
                                    if !is_protocol_osc && !is_large_vte_osc && prefix.contains(&b';')
                                    {
                                        let stop = find_osc_stop(&chunk[osc_start..]);
                                        if stop > crate::MAX_VTE_TITLE_OSC_BYTES {
                                            let term_pos = osc_start + stop;
                                            if term_pos < chunk.len() && chunk[term_pos] == 0x07 {
                                                outcome.has_osc = true;
                                                saw_skip_vte_seq = true;
                                                idx = term_pos + 1;
                                                continue;
                                            }
                                            if term_pos + 1 < chunk.len()
                                                && chunk[term_pos] == 0x1b
                                                && chunk[term_pos + 1] == b'\\'
                                            {
                                                outcome.has_osc = true;
                                                saw_skip_vte_seq = true;
                                                idx = term_pos + 2;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        self.state = ScanState::Esc;
                    }
                    b'\n' => {
                        only_skip_vte = false;
                        outcome.total_newlines += 1;
                    }
                    _ => {
                        only_skip_vte = false;
                        saw_ground_cr = true;
                    }
                }
                idx += 1;
                continue;
            }

            // Bulk SIMD/slice fast paths for string & CSI states.
            match self.state {
                ScanState::Csi if self.csi_buf.is_empty() && !self.csi_overflow => {
                    let start = idx;
                    let mut p = idx;
                    while p < chunk.len() && (0x20..=0x3f).contains(&chunk[p]) {
                        p += 1;
                    }
                    if p < chunk.len() && (0x40..=0x7e).contains(&chunk[p]) {
                        let params = &chunk[start..p];
                        let final_byte = chunk[p];
                        idx = p + 1;
                        if params.len() <= MAX_CSI_BUF
                            && ((!matches!(final_byte, b'm' | b'K' | b'C' | b'D' | b'G'))
                                || params.first().is_some_and(|&c| c == b'>' || c == b'?'))
                        {
                            self.handle_csi_slice(
                                params,
                                final_byte,
                                now,
                                &mut outcome,
                                &mut saw_redraw_csi,
                            );
                        }
                        self.state = ScanState::Ground;
                        continue;
                    }
                    if p > start {
                        let slice = &chunk[start..p];
                        if slice.len() <= MAX_CSI_BUF {
                            self.csi_buf.extend_from_slice(slice);
                        } else {
                            self.csi_overflow = true;
                        }
                        idx = p;
                        if idx >= chunk.len() {
                            break;
                        }
                    }
                }
                ScanState::Osc => {
                    let rem = &chunk[idx..];
                    let stop = find_osc_stop(rem);
                    if stop > 0 {
                        let slice = &rem[..stop];
                        // Classify the OSC command prefix as soon as `;` (or >= 10 bytes) is
                        // available so OSCs not handled by `ProtocolInterceptor` (e.g. `OSC 0/2`
                        // titles, `OSC 8`, `OSC 52`, unknown OSCs) immediately SIMD-skip without
                        // copying kilobytes into `osc_buf`.
                        if !self.osc_limit_checked {
                            let need = 10usize.saturating_sub(self.osc_buf.len());
                            let probe = slice.len().min(need);
                            if probe > 0 {
                                self.osc_buf.extend_from_slice(&slice[..probe]);
                            }
                            let has_semi = self.osc_buf.contains(&b';');
                            if has_semi || self.osc_buf.len() >= 10 {
                                self.osc_limit_checked = true;
                                if self.osc_buf.starts_with(b"1337;File=") {
                                    self.osc_limit = MAX_OSC_INLINE_IMAGE_BUF;
                                } else if self.osc_buf.starts_with(b"1337;")
                                    && self.osc_buf.len() < 10
                                {
                                    // Keep checking until we know if `1337;File=` matches.
                                    self.osc_limit_checked = false;
                                } else if self.osc_buf.starts_with(b"7;")
                                    || self.osc_buf.starts_with(b"9;")
                                    || self.osc_buf.starts_with(b"99;")
                                    || self.osc_buf.starts_with(b"133;")
                                    || self.osc_buf.starts_with(b"777;")
                                    || self.osc_buf.starts_with(b"7770;")
                                {
                                    self.osc_limit = MAX_OSC_BUF;
                                } else {
                                    self.reset_osc_buf();
                                    self.state = ScanState::OscDrop;
                                    idx += stop;
                                    if idx >= chunk.len() {
                                        break;
                                    }
                                    continue;
                                }
                            }
                            let rest = &slice[probe..];
                            if !rest.is_empty() {
                                if !self.osc_limit_checked {
                                    let need2 = 10usize.saturating_sub(self.osc_buf.len());
                                    let p2 = rest.len().min(need2);
                                    self.osc_buf.extend_from_slice(&rest[..p2]);
                                    if self.osc_buf.len() >= 10 {
                                        self.osc_limit_checked = true;
                                        if self.osc_buf.starts_with(b"1337;File=") {
                                            self.osc_limit = MAX_OSC_INLINE_IMAGE_BUF;
                                        } else {
                                            self.reset_osc_buf();
                                            self.state = ScanState::OscDrop;
                                            idx += stop;
                                            if idx >= chunk.len() {
                                                break;
                                            }
                                            continue;
                                        }
                                    }
                                    let rest2 = &rest[p2..];
                                    let budget = self.osc_limit.saturating_sub(self.osc_buf.len());
                                    if rest2.len() <= budget {
                                        self.osc_buf.extend_from_slice(rest2);
                                    } else {
                                        self.reset_osc_buf();
                                        self.state = ScanState::OscDrop;
                                    }
                                } else {
                                    let budget = self.osc_limit.saturating_sub(self.osc_buf.len());
                                    if rest.len() <= budget {
                                        self.osc_buf.extend_from_slice(rest);
                                    } else {
                                        self.reset_osc_buf();
                                        self.state = ScanState::OscDrop;
                                    }
                                }
                            }
                        } else {
                            let budget = self.osc_limit.saturating_sub(self.osc_buf.len());
                            if slice.len() <= budget {
                                self.osc_buf.extend_from_slice(slice);
                            } else {
                                self.reset_osc_buf();
                                self.state = ScanState::OscDrop;
                            }
                        }
                        idx += stop;
                        if idx >= chunk.len() {
                            break;
                        }
                    }
                }
                ScanState::OscDrop => {
                    let stop = find_osc_stop(&chunk[idx..]);
                    idx += stop;
                    if idx >= chunk.len() {
                        break;
                    }
                }
                ScanState::Dcs => {
                    let rem = &chunk[idx..];
                    let stop = find_st_stop(rem);
                    if stop > 0 {
                        let slice = &rem[..stop];
                        let remaining_budget = self.dcs_limit.saturating_sub(self.dcs_buf.len());
                        let take = slice.len().min(remaining_budget);
                        if take > 0 {
                            self.dcs_buf.extend_from_slice(&slice[..take]);
                        }
                        if !self.dcs_limit_checked
                            && (self.dcs_buf.len() >= 32
                                || self.dcs_buf.contains(&b'q')
                                || take < slice.len())
                        {
                            self.dcs_limit_checked = true;
                            if crate::sixel::is_sixel_dcs_prefix(&self.dcs_buf) {
                                self.dcs_limit = MAX_SIXEL_DCS_BUF;
                                let extra_budget =
                                    self.dcs_limit.saturating_sub(self.dcs_buf.len());
                                let rest = &slice[take..];
                                let extra_take = rest.len().min(extra_budget);
                                if extra_take > 0 {
                                    self.dcs_buf.extend_from_slice(&rest[..extra_take]);
                                }
                                if take + extra_take < slice.len() {
                                    self.reset_dcs_buf();
                                    self.state = ScanState::DcsDrop;
                                }
                            } else if take < slice.len() {
                                self.reset_dcs_buf();
                                self.state = ScanState::DcsDrop;
                            }
                        } else if take < slice.len() {
                            self.reset_dcs_buf();
                            self.state = ScanState::DcsDrop;
                        }
                        idx += stop;
                        if idx >= chunk.len() {
                            break;
                        }
                    }
                }
                ScanState::DcsDrop => {
                    let stop = find_st_stop(&chunk[idx..]);
                    idx += stop;
                    if idx >= chunk.len() {
                        break;
                    }
                }
                ScanState::ApcG => {
                    let rem = &chunk[idx..];
                    let stop = find_st_stop(rem);
                    if stop > 0 {
                        let slice = &rem[..stop];
                        if self.apc_buf.len() + slice.len() <= MAX_APC_BUF {
                            self.apc_buf.extend_from_slice(slice);
                        } else {
                            only_skip_vte = false;
                            self.apc_buf = Vec::new();
                            self.state = ScanState::ApcDrop;
                        }
                        idx += stop;
                        if idx >= chunk.len() {
                            break;
                        }
                    }
                }
                ScanState::ApcDrop | ScanState::SosPm => {
                    let stop = find_st_stop(&chunk[idx..]);
                    idx += stop;
                    if idx >= chunk.len() {
                        break;
                    }
                }
                _ => {}
            }

            let b = chunk[idx];
            idx += 1;

            // Per ECMA-48, CAN (0x18) and SUB (0x1A) abort any in-progress control sequence immediately.
            if b == 0x18 || b == 0x1a {
                only_skip_vte = false;
                self.csi_buf.clear();
                self.csi_overflow = false;
                self.reset_osc_buf();
                self.reset_dcs_buf();
                if !self.apc_buf.is_empty() {
                    self.apc_buf = Vec::new();
                }
                self.state = ScanState::Ground;
                continue;
            }

            match self.state {
                ScanState::Ground => unreachable!(),
                ScanState::Esc => {
                    if b == b'_' {
                        outcome.has_apc = true;
                        self.state = ScanState::ApcStart;
                    } else if b == b'c' {
                        only_skip_vte = false;
                        // RIS (Reset to Initial State): clear sync/DECTCEM/reporting state so the
                        // interceptor stays in lockstep with `alacritty_terminal`.
                        self.sync_active = false;
                        self.sync_started_at = None;
                        self.unicode_core_mode = false;
                        self.declrmm = false;
                        self.sixel_display_mode = false;
                        self.sixel_cursor_right = false;
                        self.cursor_hidden = false;
                        self.dectcem_hidden_at = None;
                        self.clear_redraw_coalesce();
                        saw_redraw_csi = false;
                        self.color_scheme_reporting.store(false, Ordering::Release);
                        self.in_band_resize_reporting.store(false, Ordering::Release);
                        self.reverse_video.store(false, Ordering::Release);
                        self.modify_other_keys.store(0, Ordering::Release);
                        self.pending_osc99 = None;
                        // Discard any graphics, prompts, progress, or notifications parsed before
                        // `RIS` (`ESC c`) in the same chunk so they never survive a full reset.
                        outcome.graphics_commands.clear();
                        outcome.inline_image_commands.clear();
                        outcome.sixel_commands.clear();
                        outcome.prompt_events.clear();
                        outcome.notifications.clear();
                        outcome.progress = None;
                        outcome.cwd = None;
                        outcome.file_drop_policy = Some(FileDropPolicy::Disabled);
                        outcome.had_ris_reset = true;
                        outcome.had_full_clear = true;
                        outcome.sync_ended = true;
                        self.state = ScanState::Ground;
                    } else {
                        only_skip_vte = false;
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::EscHash => {
                    only_skip_vte = false;
                    if matches!(b, b'3' | b'4' | b'5' | b'6') {
                        outcome.has_inline_ext = true;
                        self.state = ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else if (0x20..=0x2f).contains(&b) {
                        self.state = ScanState::EscIntermediate;
                    } else if (0x30..=0x7e).contains(&b) {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::EscIntermediate => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else if (0x30..=0x7e).contains(&b) {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::Csi => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.csi_buf.clear();
                        self.csi_overflow = false;
                        self.state = ScanState::Esc;
                    } else if (0x40..=0x7e).contains(&b) {
                        if !self.csi_overflow
                            && (b != b'm'
                                || self
                                    .csi_buf
                                    .first()
                                    .is_some_and(|&c| c == b'>' || c == b'?'))
                        {
                            let buf = std::mem::take(&mut self.csi_buf);
                            self.handle_csi_slice(&buf, b, now, &mut outcome, &mut saw_redraw_csi);
                            self.csi_buf = buf;
                        }
                        self.csi_buf.clear();
                        self.csi_overflow = false;
                        self.state = ScanState::Ground;
                    } else if (0x20..=0x3f).contains(&b) {
                        if !self.csi_overflow && self.csi_buf.len() < MAX_CSI_BUF {
                            self.csi_buf.push(b);
                        } else {
                            self.csi_overflow = true;
                        }
                    }
                }
                ScanState::Osc => {
                    only_skip_vte = false;
                    if b == 0x07 {
                        // BEL terminates OSC.
                        self.handle_osc(&mut outcome);
                        self.reset_osc_buf();
                        self.state = ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = ScanState::OscEsc;
                    }
                }
                ScanState::OscEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        // ST (`ESC \`) terminates OSC.
                        self.handle_osc(&mut outcome);
                        self.reset_osc_buf();
                        self.state = ScanState::Ground;
                    } else {
                        self.reset_osc_buf();
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::OscDrop => {
                    only_skip_vte = false;
                    if b == 0x07 {
                        self.state = ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = ScanState::OscDropEsc;
                    }
                }
                ScanState::OscDropEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        self.state = ScanState::Ground;
                    } else {
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::Dcs => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.state = ScanState::DcsEsc;
                    }
                }
                ScanState::DcsEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        self.handle_dcs(&mut outcome);
                        self.reset_dcs_buf();
                        self.state = ScanState::Ground;
                    } else {
                        self.reset_dcs_buf();
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::DcsDrop => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.state = ScanState::DcsDropEsc;
                    }
                }
                ScanState::DcsDropEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        self.state = ScanState::Ground;
                    } else {
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::ApcStart => {
                    if b == b'G' {
                        self.apc_buf.clear();
                        self.state = ScanState::ApcG;
                    } else {
                        only_skip_vte = false;
                        if b == 0x1b {
                            self.state = ScanState::SosPmEsc;
                        } else {
                            self.state = ScanState::SosPm;
                        }
                    }
                }
                ScanState::ApcG => {
                    if b == 0x1b {
                        self.state = ScanState::ApcEsc;
                    }
                }
                ScanState::ApcEsc => {
                    if b == b'\\' {
                        saw_skip_vte_seq = true;
                        outcome
                            .graphics_commands
                            .push(ApcCommand::Owned(std::mem::take(&mut self.apc_buf)));
                        self.state = ScanState::Ground;
                    } else {
                        only_skip_vte = false;
                        self.apc_buf = Vec::new();
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::ApcDrop => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.state = ScanState::ApcDropEsc;
                    }
                }
                ScanState::ApcDropEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        self.state = ScanState::Ground;
                    } else {
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
                ScanState::SosPm => {
                    only_skip_vte = false;
                    if b == 0x1b {
                        self.state = ScanState::SosPmEsc;
                    }
                }
                ScanState::SosPmEsc => {
                    only_skip_vte = false;
                    if b == b'\\' {
                        self.state = ScanState::Ground;
                    } else {
                        self.enter_after_esc(b, &mut outcome);
                    }
                }
            }
        }

        if self.state != ScanState::Ground {
            only_skip_vte = false;
            // Chunk ended mid-sequence (e.g. split `ESC ]`, `DCS ... ESC`, `APC ... ESC`):
            // ensure both `OscLengthGuard` and `InlineExtState` observe the partial tail.
            outcome.has_inline_ext = true;
            if matches!(
                self.state,
                ScanState::Esc
                    | ScanState::Osc
                    | ScanState::OscEsc
                    | ScanState::OscDrop
                    | ScanState::OscDropEsc
                    | ScanState::DcsEsc
                    | ScanState::DcsDropEsc
                    | ScanState::ApcEsc
                    | ScanState::ApcDropEsc
                    | ScanState::SosPmEsc
            ) {
                outcome.has_osc = true;
            }
        }

        outcome.skip_vte_entirely =
            only_skip_vte && self.state == ScanState::Ground && saw_skip_vte_seq;

        if saw_redraw_csi && !outcome.had_full_clear && !outcome.sync_ended {
            self.arm_redraw_coalesce(now, REDRAW_COALESCE_QUIET, REDRAW_COALESCE_MAX);
        } else if saw_ground_cr && outcome.total_newlines == 0 && !outcome.sync_ended {
            outcome.had_redraw_csi = true;
            self.arm_redraw_coalesce(now, REDRAW_COALESCE_QUIET, REDRAW_COALESCE_MAX);
        }

        if !outcome.sync_ended
            && let Some(delay) = self.sync_defer_remaining(now)
        {
            outcome.suppress_wakeup = true;
            outcome.defer_wakeup_for = Some(delay);
        }
        outcome
    }

    /// Refine redraw coalescing after `parser.advance` using actual grid cursor transitions.
    ///
    /// On Windows ConPTY (and split CLI progress bars such as Docker BuildKit), an in-place
    /// multi-line redraw jumps the cursor *upward* to repaint earlier rows and then returns
    /// back down to the bottom line across several pipe reads—often with ConPTY wrapping each
    /// intermediate flush in `CSI ? 25 l ... CSI ? 25 h`. Holding the frame while the cursor
    /// is stranded above its pre-jump resting row (bounded by `UPWARD_JUMP_MAX`) keeps the
    /// rendered cursor steady instead of jumping up and down between rows.
    pub(crate) fn finalize_chunk(
        &mut self,
        outcome: &mut ScanOutcome,
        prev_cursor_line: i32,
        new_cursor_line: i32,
        was_alt: bool,
        is_alt: bool,
        scrolled_lines: i32,
    ) {
        // Ultra-fast exit when no sync/coalesce timers are active and cursor did not jump upward.
        if !self.sync_active
            && !self.cursor_hidden
            && self.dectcem_hidden_at.is_none()
            && self.redraw_coalesce_until.is_none()
            && self.redraw_return_row.is_none()
            && !self.dectcem_shown_in_chunk
            && (is_alt || new_cursor_line >= prev_cursor_line || outcome.had_full_clear)
        {
            outcome.suppress_wakeup = false;
            outcome.defer_wakeup_for = None;
            return;
        }
        let now = Instant::now();

        if was_alt != is_alt || outcome.had_full_clear || outcome.sync_ended {
            self.clear_redraw_coalesce();
        } else if !is_alt {
            if let Some(mut anchor) = self.redraw_return_row {
                if scrolled_lines > 0 {
                    anchor = (anchor - scrolled_lines).max(0);
                    self.redraw_return_row = Some(anchor);
                }
                if new_cursor_line < anchor {
                    // Cursor is still above its pre-jump resting row (mid multi-line redraw).
                    self.arm_redraw_coalesce(now, UPWARD_JUMP_QUIET, UPWARD_JUMP_MAX);
                } else {
                    // Cursor returned to (or moved past) its resting row -> redraw finished.
                    self.redraw_return_row = None;
                    if RETURN_SETTLE_DELAY.is_zero() {
                        self.redraw_coalesce_until = None;
                        self.redraw_coalesce_cap = None;
                    } else {
                        let settle_until = now + RETURN_SETTLE_DELAY;
                        self.redraw_coalesce_until = Some(settle_until);
                        self.redraw_coalesce_cap = Some(settle_until);
                    }
                }
            } else if new_cursor_line < prev_cursor_line {
                // Primary-screen cursor jumped upward without clearing the screen:
                // hold until it returns to `prev_cursor_line` or the quiet timer expires.
                self.redraw_return_row = Some(prev_cursor_line);
                self.arm_redraw_coalesce(now, UPWARD_JUMP_QUIET, UPWARD_JUMP_MAX);
            } else if !self.cursor_hidden && !self.sync_active && self.dectcem_shown_in_chunk {
                // Same-row (or downward) ConPTY / PSReadLine update that completed with `CSI ? 25 h`
                // (e.g. holding `a`, `Backspace`, or `Delete` at the prompt): cursor did not jump
                // upward and is already visible, so paint immediately with zero key-repeat lag.
                self.clear_redraw_coalesce();
            }
        }

        if outcome.sync_ended {
            outcome.suppress_wakeup = false;
            outcome.defer_wakeup_for = None;
        } else if let Some(delay) = self.sync_defer_remaining(now) {
            outcome.suppress_wakeup = true;
            outcome.defer_wakeup_for = Some(delay);
        } else {
            outcome.suppress_wakeup = false;
            outcome.defer_wakeup_for = None;
        }
    }

    fn handle_csi_slice(
        &mut self,
        csi_params: &[u8],
        final_byte: u8,
        now: Instant,
        outcome: &mut ScanOutcome,
        saw_redraw_csi: &mut bool,
    ) {
        // Handle single and compound DEC private modes (`CSI ? 25 l`, `CSI ? 12 ; 25 h`, etc.).
        if matches!(final_byte, b'h' | b'l')
            && let Some(params) = csi_params.strip_prefix(b"?")
        {
            let enable = final_byte == b'h';
            let mut emitted_2048_in_csi = false;
            for param in params.split(|&b| b == b';') {
                match (param, enable) {
                    // Leaving alternate screen (`?1049l` / `?1047l` / `?47l`) auto-clears any
                    // opt-in inline file-drop policy so a crashed or abruptly exited TUI never
                    // leaves raw Base64 drops active for a normal shell prompt.
                    (b"1049" | b"1047" | b"47", false) => {
                        outcome.file_drop_policy = Some(FileDropPolicy::Disabled);
                    }
                    // DECSCNM (DEC mode 5): reverse video screen mode.
                    (b"5", true) => {
                        self.reverse_video.store(true, Ordering::Release);
                    }
                    (b"5", false) => {
                        self.reverse_video.store(false, Ordering::Release);
                    }
                    // DECTCEM (DEC mode 25): cursor visibility.
                    // Transitioning visible -> hidden starts a brief implicit sync window so
                    // split ConPTY / PSReadLine / progress-bar redraws don't flicker the cursor.
                    (b"25", false) => {
                        if !self.cursor_hidden {
                            self.cursor_hidden = true;
                            self.dectcem_hidden_at = Some(now);
                            self.dectcem_hidden_in_chunk = true;
                        }
                    }
                    (b"25", true) => {
                        let was_transient = self.dectcem_hidden_at.take().is_some();
                        self.cursor_hidden = false;
                        self.dectcem_shown_in_chunk = true;
                        // Only treat `CSI ? 25 h` as an explicit immediate flush when the cursor
                        // was hidden in an *earlier* chunk and no in-place/upward redraw is active.
                        // Windows ConPTY wraps every micro-flush in a same-chunk `?25l ... ?25h`
                        // pair, so clearing redraw coalescing here would expose mid-redraw cursor
                        // jumps on upper rows.
                        if was_transient
                            && !self.dectcem_hidden_in_chunk
                            && !self.sync_active
                            && !outcome.had_redraw_csi
                            && self.redraw_return_row.is_none()
                        {
                            self.redraw_coalesce_started_at = None;
                            self.redraw_coalesce_until = None;
                            self.redraw_coalesce_cap = None;
                            self.redraw_return_row = None;
                            outcome.sync_ended = true;
                        }
                    }
                    // DECLRMM (DEC mode 69): Left and Right Margin Mode
                    (b"69", true) => {
                        self.declrmm = true;
                    }
                    (b"69", false) => {
                        self.declrmm = false;
                    }
                    // DECSDM (DEC mode 80): Sixel Display Mode
                    (b"80", true) => {
                        self.sixel_display_mode = true;
                    }
                    (b"80", false) => {
                        self.sixel_display_mode = false;
                    }
                    // DEC mode 8452: Sixel scrolling leaves cursor to right of graphic
                    (b"8452", true) => {
                        self.sixel_cursor_right = true;
                    }
                    (b"8452", false) => {
                        self.sixel_cursor_right = false;
                    }
                    // DEC mode 2026: synchronized update (never reset watchdog while active).
                    (b"2026", true) => {
                        if !self.sync_active {
                            self.sync_active = true;
                            self.sync_started_at = Some(now);
                        }
                    }
                    (b"2026", false) => {
                        if self.sync_active {
                            self.sync_active = false;
                            self.sync_started_at = None;
                            self.redraw_coalesce_started_at = None;
                            self.redraw_coalesce_until = None;
                            self.redraw_coalesce_cap = None;
                            self.redraw_return_row = None;
                            outcome.sync_ended = true;
                        }
                    }
                    // DEC mode 2027: Unicode Core (UAX #29 grapheme clustering)
                    (b"2027", true) => {
                        self.unicode_core_mode = true;
                    }
                    (b"2027", false) => {
                        self.unicode_core_mode = false;
                    }
                    // DEC mode 2031: live light/dark color scheme notifications
                    (b"2031", true) => {
                        self.color_scheme_reporting.store(true, Ordering::Release);
                    }
                    (b"2031", false) => {
                        self.color_scheme_reporting.store(false, Ordering::Release);
                    }
                    // DEC mode 2048: in-band window resize reporting (emit once per CSI enable)
                    (b"2048", true) => {
                        self.in_band_resize_reporting.store(true, Ordering::Release);
                        if !emitted_2048_in_csi {
                            emitted_2048_in_csi = true;
                            let sz = *self.size.lock();
                            outcome.replies.push(format_in_band_resize_report(sz));
                        }
                    }
                    (b"2048", false) => {
                        self.in_band_resize_reporting
                            .store(false, Ordering::Release);
                    }
                    _ => {}
                }
            }
            return;
        }

        match (csi_params, final_byte) {
            // DECSTR (`CSI ! p`): Soft Terminal Reset clears transient sync/DECTCEM/Mode 2027/DECLRMM state.
            (b"!", b'p') => {
                self.sync_active = false;
                self.sync_started_at = None;
                self.unicode_core_mode = false;
                self.declrmm = false;
                self.cursor_hidden = false;
                self.dectcem_hidden_at = None;
                self.reverse_video.store(false, Ordering::Release);
                self.modify_other_keys.store(0, Ordering::Release);
                self.clear_redraw_coalesce();
                *saw_redraw_csi = false;
                outcome.sync_ended = true;
                outcome.has_inline_ext = true;
            }
            // modifyOtherKeys (`CSI > 4 ; 0/1/2 m`, `CSI > m`, `CSI > 4 n`, and query `CSI ? 4 m`)
            (b">" | b">4" | b">4;0", b'm') | (b">4", b'n') => {
                self.modify_other_keys.store(0, Ordering::Release);
            }
            (b">4;1", b'm') => {
                self.modify_other_keys.store(1, Ordering::Release);
            }
            (b">4;2", b'm') => {
                self.modify_other_keys.store(2, Ordering::Release);
            }
            (b"?4", b'm') => {
                let level = self.modify_other_keys.load(Ordering::Acquire);
                outcome
                    .replies
                    .push(format!("\x1b[>4;{level}m").into_bytes());
            }
            // VT420 rectangular area operations (`CSI ... $ x/z/{/v/r/t`) handled inline.
            (params, b'x' | b'z' | b'{' | b'v' | b'r' | b't') if params.ends_with(b"$") => {
                outcome.has_inline_ext = true;
            }
            // DECSCA (`CSI Ps " q`) handled inline.
            (params, b'q') if params.ends_with(b"\"") => {
                outcome.has_inline_ext = true;
            }
            // DECSEL / DECSED (`CSI ? Ps K` / `CSI ? Ps J`) handled inline.
            (params, b'K' | b'J') if params.starts_with(b"?") => {
                outcome.has_inline_ext = true;
            }
            // DECIC / DECDC (`CSI Pn ' }` / `CSI Pn ' ~`) handled inline.
            (params, b'}' | b'~') if params.ends_with(b"'") => {
                outcome.has_inline_ext = true;
            }
            // DECSLRM (`CSI Pl ; Pr s`) when `DECLRMM` (`?69`) is enabled.
            (params, b's')
                if self.declrmm && !params.starts_with(b"?") && !params.starts_with(b">") =>
            {
                outcome.has_inline_ext = true;
            }
            // DECRQM query for DECSCNM (`CSI ? 5 $ p`)
            (b"?5$", b'p') => {
                let ps = if self.reverse_video.load(Ordering::Acquire) {
                    b'1'
                } else {
                    b'2'
                };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'5', b';', ps, b'$', b'y']);
            }
            // DECRQM query for DECLRMM (`CSI ? 69 $ p`)
            (b"?69$", b'p') => {
                let ps = if self.declrmm { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'6', b'9', b';', ps, b'$', b'y']);
            }
            // DECRQM query for DECSDM (`CSI ? 80 $ p`)
            (b"?80$", b'p') => {
                let ps = if self.sixel_display_mode { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'8', b'0', b';', ps, b'$', b'y']);
            }
            // DECRQM query for DEC mode 8452 (`CSI ? 8452 $ p`)
            (b"?8452$", b'p') => {
                let ps = if self.sixel_cursor_right { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'8', b'4', b'5', b'2', b';', ps, b'$', b'y']);
            }
            // XTSMGRAPHICS (`CSI ? Pi ; Pa [; Pv] S`): Sixel color registers & geometry query
            (params, b'S') if params.starts_with(b"?") => {
                if let Some(reply) = self.handle_xtsmgraphics(&params[1..]) {
                    outcome.replies.push(reply);
                }
            }
            // DECRQM query for DEC mode 2026 (`CSI ? 2026 $ p`)
            (b"?2026$", b'p') => {
                let ps = if self.sync_active { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'2', b'0', b'2', b'6', b';', ps, b'$', b'y']);
            }
            // DECRQM query for DEC mode 2027 (`CSI ? 2027 $ p`)
            (b"?2027$", b'p') => {
                let ps = if self.unicode_core_mode { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'2', b'0', b'2', b'7', b';', ps, b'$', b'y']);
            }
            // DECRQM query for DEC mode 2031 (`CSI ? 2031 $ p`)
            (b"?2031$", b'p') => {
                let enabled = self.color_scheme_reporting.load(Ordering::Acquire);
                let ps = if enabled { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'2', b'0', b'3', b'1', b';', ps, b'$', b'y']);
            }
            // Color scheme query (`CSI ? 996 n`) -> reply `CSI ? 997 ; 1 n` (dark) or `2` (light)
            (b"?996", b'n') => {
                let is_dark = self.is_dark_theme.load(Ordering::Acquire);
                outcome
                    .replies
                    .push(format_color_scheme_report(is_dark).to_vec());
            }
            // XTVERSION (`CSI > 0 q` or `CSI > q`) -> reply `DCS > | Fjord <version> ST`
            (b">" | b">0", b'q') => {
                outcome.replies.push(
                    format!("\x1bP>|Fjord {}\x1b\\", env!("CARGO_PKG_VERSION")).into_bytes(),
                );
            }
            // Read-only XTWINOPS size queries (`CSI 14 t`, `CSI 16 t`, `CSI 18 t`).
            // Mutating window-manipulation and title-readback operations remain blocked.
            (b"14", b't') => {
                let sz = *self.size.lock();
                outcome
                    .replies
                    .push(format!("\x1b[4;{};{}t", sz.pixel_height, sz.pixel_width).into_bytes());
            }
            (b"16", b't') => {
                let sz = *self.size.lock();
                let cell_h = sz.pixel_height / sz.rows.max(1);
                let cell_w = sz.pixel_width / sz.cols.max(1);
                outcome
                    .replies
                    .push(format!("\x1b[6;{cell_h};{cell_w}t").into_bytes());
            }
            (b"18", b't') => {
                let sz = *self.size.lock();
                outcome
                    .replies
                    .push(format!("\x1b[8;{};{}t", sz.rows, sz.cols).into_bytes());
            }
            // DECRQM query for DEC mode 2048 (`CSI ? 2048 $ p`)
            (b"?2048$", b'p') => {
                let enabled = self.in_band_resize_reporting.load(Ordering::Acquire);
                let ps = if enabled { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'2', b'0', b'4', b'8', b';', ps, b'$', b'y']);
            }
            // Full-display erase (`CSI 2 J` / `CSI 3 J`, e.g. `clear` / `cls`) resets any
            // upward-jump anchor so the cleared screen paints promptly.
            (b"2", b'J') => {
                outcome.had_full_clear = true;
                *saw_redraw_csi = false;
                self.clear_redraw_coalesce();
            }
            (b"3", b'J') => {
                outcome.had_full_clear = true;
                outcome.had_erase_scrollback = true;
                *saw_redraw_csi = false;
                self.clear_redraw_coalesce();
            }
            // Vertical/absolute cursor repositioning or screen erase: coalesce split
            // ConPTY / progress-bar redraws into one atomic frame so the cursor never visibly
            // jumps between rows mid-update. Same-row horizontal `CSI G` / `CSI K` erases
            // (used by shells during rapid `Backspace`/`Delete` repeat) are excluded so key
            // repeat stays zero-latency.
            (params, b'A' | b'B' | b'E' | b'F' | b'H' | b'f' | b'd' | b'J' | b's' | b'u')
                if !params.starts_with(b"?") && !params.starts_with(b">") =>
            {
                outcome.had_redraw_csi = true;
                *saw_redraw_csi = true;
            }
            _ => {}
        }
    }

    /// Handle `XTSMGRAPHICS` (`CSI ? Pi ; Pa [; Pv] S`) queries for Sixel registers & geometry.
    fn handle_xtsmgraphics(&self, params: &[u8]) -> Option<Vec<u8>> {
        let spec = std::str::from_utf8(params).ok()?;
        let mut parts = spec.split(';');
        let pi: u32 = parts.next()?.parse().ok()?;
        let pa: u32 = parts.next()?.parse().ok()?;
        match (pi, pa) {
            // Pi=1: number of Sixel color registers (read / reset / set / read max).
            (1, 1..=4) => Some(
                format!("\x1b[?1;0;{}S", crate::sixel::SIXEL_COLOR_REGISTERS).into_bytes(),
            ),
            // Pi=2: Sixel graphics geometry in pixels.
            (2, 1..=3) => {
                let sz = *self.size.lock();
                let w = u32::from(sz.pixel_width).clamp(640, crate::graphics::MAX_IMAGE_DIM);
                let h = u32::from(sz.pixel_height).clamp(480, crate::graphics::MAX_IMAGE_DIM);
                Some(format!("\x1b[?2;0;{w};{h}S").into_bytes())
            }
            (2, 4) => Some(
                format!(
                    "\x1b[?2;0;{};{}S",
                    crate::graphics::MAX_IMAGE_DIM,
                    crate::graphics::MAX_IMAGE_DIM
                )
                .into_bytes(),
            ),
            _ => Some(format!("\x1b[?{pi};1;0S").into_bytes()),
        }
    }

    /// Handle DEC Sixel (`DCS P1;P2;P3 q <data> ST`), `DECRQSS` (`DCS $ q ... ST`),
    /// and `XTGETTCAP` (`DCS + q <hex-cap> ST`).
    fn handle_dcs(&mut self, outcome: &mut ScanOutcome) {
        if self.dcs_buf.starts_with(b"$q") {
            outcome.has_inline_ext = true;
            return;
        }
        if crate::sixel::is_sixel_dcs_payload(&self.dcs_buf) {
            if outcome.sixel_commands.len() < 8 {
                outcome.sixel_commands.push(SixelCommand {
                    payload: std::mem::take(&mut self.dcs_buf),
                    display_mode: self.sixel_display_mode,
                    cursor_right: self.sixel_cursor_right,
                });
            }
            return;
        }
        let Some(rest) = self.dcs_buf.strip_prefix(b"+q") else {
            return;
        };
        let Ok(spec) = std::str::from_utf8(rest) else {
            return;
        };
        for hex_cap in spec.split(';').take(16) {
            if hex_cap.is_empty() || hex_cap.len() > 128 {
                continue;
            }
            let Some(cap_bytes) = hex_decode(hex_cap) else {
                continue;
            };
            let Ok(cap_name) = std::str::from_utf8(&cap_bytes) else {
                continue;
            };
            let canonical_hex = hex_encode(&cap_bytes);
            if let Some(value) = lookup_terminfo_cap(cap_name) {
                if value.is_empty() {
                    outcome
                        .replies
                        .push(format!("\x1bP1+r{canonical_hex}\x1b\\").into_bytes());
                } else {
                    let val_hex = hex_encode(value.as_bytes());
                    outcome
                        .replies
                        .push(format!("\x1bP1+r{canonical_hex}={val_hex}\x1b\\").into_bytes());
                }
            } else {
                outcome
                    .replies
                    .push(format!("\x1bP0+r{canonical_hex}\x1b\\").into_bytes());
            }
        }
    }

    fn reset_osc_buf(&mut self) {
        if self.osc_buf.capacity() > MAX_OSC_BUF * 2 {
            self.osc_buf = Vec::new();
        } else {
            self.osc_buf.clear();
        }
        self.osc_limit = MAX_OSC_BUF;
        self.osc_limit_checked = false;
    }

    fn reset_dcs_buf(&mut self) {
        if self.dcs_buf.capacity() > MAX_DCS_BUF * 2 {
            self.dcs_buf = Vec::new();
        } else {
            self.dcs_buf.clear();
        }
        self.dcs_limit = MAX_DCS_BUF;
        self.dcs_limit_checked = false;
    }

    fn handle_osc(&mut self, outcome: &mut ScanOutcome) {
        if let Some(rest) = self.osc_buf.strip_prefix(b"1337;File=") {
            if outcome.inline_image_commands.len() < 8 {
                outcome.inline_image_commands.push(rest.to_vec());
            }
            return;
        }
        let Ok(payload) = std::str::from_utf8(&self.osc_buf) else {
            return;
        };
        let Some((code, body)) = payload.split_once(';') else {
            return;
        };

        match code {
            // OSC 7: Current working directory (`file://<host>/<percent-encoded-path>`).
            // Ignored on remote SSH sessions so untrusted servers cannot spoof local CWD paths.
            "7" => {
                if self.allow_local_cwd
                    && let Some(path) = parse_osc7_cwd(body)
                {
                    outcome.cwd = Some(path);
                }
            }
            // OSC 9: Progress bar (`9;4;...`), Windows CWD (`9;9;<path>`), or desktop notification (`9;<msg>`)
            "9" => {
                if let Some(rest) = body.strip_prefix("4;") {
                    if let Some(state) = parse_osc9_progress(rest) {
                        outcome.progress = Some(state);
                    }
                } else if body == "4" {
                    outcome.progress = Some(ProgressState::None);
                } else if let Some(rest) = body.strip_prefix("9;") {
                    if self.allow_local_cwd
                        && let Some(path) = parse_osc9_cwd(rest)
                    {
                        outcome.cwd = Some(path);
                    }
                } else {
                    let clean = sanitize_notification_text(body, 256);
                    if !clean.is_empty()
                        && outcome.notifications.len() < 4
                        && self.take_notification_token(Instant::now())
                    {
                        outcome.notifications.push(TerminalNotification {
                            title: None,
                            body: clean,
                        });
                    }
                }
            }
            // OSC 133: Semantic prompt / command marks (bounded per chunk)
            "133" => {
                if outcome.prompt_events.len() < 64 {
                    let nl = outcome.total_newlines;
                    let mut parts = body.split(';');
                    let kind = parts.next().unwrap_or("");
                    match kind {
                        "A" => outcome
                            .prompt_events
                            .push(PromptMarkEvent::PromptStart { newlines_before: nl }),
                        "C" => outcome
                            .prompt_events
                            .push(PromptMarkEvent::CommandStart { newlines_before: nl }),
                        "D" => {
                            let exit_code = parts
                                .next()
                                .and_then(|s| s.trim().parse::<i32>().ok());
                            outcome.prompt_events.push(PromptMarkEvent::CommandEnd {
                                exit_code,
                                newlines_before: nl,
                            });
                        }
                        _ => {}
                    }
                }
            }
            // OSC 99: Structured desktop notification (`99;<meta>;<payload>`) supporting
            // single-shot and chunked (`d=0` / `d=1`) title/body payloads and base64 (`e=1`).
            "99" => {
                let owned = body.to_string();
                self.handle_osc99_notification(&owned, outcome);
            }
            // OSC 777: Desktop notification (`777;notify;<title>;<body>`)
            "777" => {
                if let Some(rest) = body.strip_prefix("notify;") {
                    let (raw_title, raw_body) = rest.split_once(';').unwrap_or(("", rest));
                    let title = sanitize_notification_text(raw_title, 128);
                    let msg = sanitize_notification_text(raw_body, 256);
                    if (!msg.is_empty() || !title.is_empty())
                        && outcome.notifications.len() < 4
                        && self.take_notification_token(Instant::now())
                    {
                        outcome.notifications.push(TerminalNotification {
                            title: (!title.is_empty()).then_some(title),
                            body: if msg.is_empty() {
                                "Notification".to_string()
                            } else {
                                msg
                            },
                        });
                    }
                }
            }
            // OSC 7770: Opt-in inline file-drop capability negotiation (`7770;file-drop=<mime|off>`)
            "7770" => {
                if let Some(policy) = parse_osc7770_file_drop(body) {
                    outcome.file_drop_policy = Some(policy);
                }
            }
            _ => {}
        }
    }

    fn handle_osc99_notification(&mut self, body: &str, outcome: &mut ScanOutcome) {
        let Some((meta, raw_payload)) = body.split_once(';') else {
            return;
        };

        let mut id = String::new();
        let mut done = true;
        let mut is_body_part = false;
        let mut base64_encoded = false;

        for pair in meta.split(':').filter(|s| !s.is_empty()).take(16) {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "i" => {
                    id = v
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        .take(48)
                        .collect();
                }
                "d" => done = v != "0",
                "p" => {
                    if v == "body" {
                        is_body_part = true;
                    } else if v != "title" {
                        // Ignore unsupported payload targets (e.g. `alive`, `icon`, `close`).
                        return;
                    }
                }
                "e" => base64_encoded = v == "1",
                _ => {}
            }
        }

        let decoded: String = if base64_encoded {
            if raw_payload.len() > 2048 {
                return;
            }
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw_payload.trim())
            else {
                return;
            };
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            raw_payload.to_string()
        };

        let chunk = sanitize_notification_text(&decoded, if is_body_part { 256 } else { 128 });

        let mut pending = match self.pending_osc99.take() {
            Some(prev) if prev.id == id && (!id.is_empty() || !done || is_body_part) => prev,
            _ => PendingOsc99 {
                id,
                ..Default::default()
            },
        };

        if is_body_part {
            if !chunk.is_empty() && pending.body.chars().count() < 256 {
                let remaining = 256usize.saturating_sub(pending.body.chars().count());
                pending.body.extend(chunk.chars().take(remaining));
            }
        } else if !chunk.is_empty() && pending.title.chars().count() < 128 {
            let remaining = 128usize.saturating_sub(pending.title.chars().count());
            pending.title.extend(chunk.chars().take(remaining));
        }

        if !done {
            self.pending_osc99 = Some(pending);
            return;
        }

        let title_str = pending.title.trim().to_string();
        let body_str = pending.body.trim().to_string();
        if title_str.is_empty() && body_str.is_empty() {
            return;
        }

        if outcome.notifications.len() < 4 && self.take_notification_token(Instant::now()) {
            let (title, body) = if body_str.is_empty() {
                (None, title_str)
            } else {
                ((!title_str.is_empty()).then_some(title_str), body_str)
            };
            outcome
                .notifications
                .push(TerminalNotification { title, body });
        }
    }
}

fn parse_osc9_progress(spec: &str) -> Option<ProgressState> {
    let mut parts = spec.split(';');
    let state = parts.next()?.trim();
    let pct = parts
        .next()
        .and_then(|p| p.trim().parse::<u16>().ok())
        .map(|v| v.min(100) as u8);
    match state {
        "0" => Some(ProgressState::None),
        "1" => Some(ProgressState::Normal(pct.unwrap_or(0))),
        "2" => Some(ProgressState::Error(pct.unwrap_or(100))),
        "3" => Some(ProgressState::Indeterminate),
        "4" => Some(ProgressState::Paused(pct.unwrap_or(0))),
        _ => None,
    }
}

fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !is_bidi_format_char(c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn lookup_terminfo_cap(name: &str) -> Option<&'static str> {
    match name {
        "TN" | "name" => Some("xterm-256color"),
        "RGB" => Some("8/8/8"),
        "Tc" | "Sync" => Some(""),
        "colors" | "Co" => Some("256"),
        "Smulx" => Some("\x1b[4:%p1%dm"),
        "Setulc" => Some("\x1b[58:2::%p1%{65536}%/%d:%p1%{256}%/%{255}%&%d:%p1%{255}%&%d%;m"),
        "setrgbf" => Some("\x1b[38:2:%p1%d:%p2%d:%p3%dm"),
        "setrgbb" => Some("\x1b[48:2:%p1%d:%p2%d:%p3%dm"),
        _ => None,
    }
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if pairs.is_empty() || !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[h, l] in pairs {
        let hi = hex_nibble(h)?;
        let lo = hex_nibble(l)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn local_machine_hostname() -> Option<&'static str> {
    static HOSTNAME: OnceLock<Option<String>> = OnceLock::new();
    HOSTNAME
        .get_or_init(|| {
            if let Ok(h) = std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                && !h.trim().is_empty()
            {
                return Some(h.trim().to_string());
            }
            #[cfg(unix)]
            let hostname_cmd = std::path::PathBuf::from("/bin/hostname");
            #[cfg(windows)]
            let hostname_cmd = std::env::var_os("SystemRoot")
                .map(|r| std::path::PathBuf::from(r).join("System32").join("hostname.exe"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\hostname.exe"));
            #[cfg(not(any(unix, windows)))]
            let hostname_cmd = std::path::PathBuf::from("hostname");
            let out = std::process::Command::new(hostname_cmd).output().ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8(out.stdout).ok()?;
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .as_deref()
}

/// RFC 8089 §2: a `file://host/path` URI only refers to a local filesystem path when `host`
/// is empty, `localhost`, loopback (`127.0.0.1` / `::1`), or matches the local machine hostname.
fn is_local_osc7_host(host: &str, local_hostname: Option<&str>) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed == "127.0.0.1"
        || trimmed == "::1"
        || trimmed == "[::1]"
    {
        return true;
    }
    let Some(local) = local_hostname else {
        return false;
    };
    if trimmed.eq_ignore_ascii_case(local) {
        return true;
    }
    fn strip_local(s: &str) -> &str {
        s.strip_suffix(".local")
            .or_else(|| s.strip_suffix(".LOCAL"))
            .unwrap_or(s)
    }
    strip_local(trimmed).eq_ignore_ascii_case(strip_local(local))
}

fn is_bidi_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate that a terminal-reported working directory is a safe local absolute path.
///
/// Rejects UNC/network paths (`\\host\share`, `//host/share`, `\\?\UNC\...`, `\\.\...`),
/// relative paths, `..` traversal segments, control characters, and Unicode Bidi overrides.
pub(crate) fn validate_safe_cwd_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control() || is_bidi_format_char(c))
    {
        return None;
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") || raw.starts_with("/\\") || raw.starts_with("\\/") {
        return None;
    }
    let bytes = raw.as_bytes();
    let is_unix_abs = bytes[0] == b'/';
    let is_windows_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_unix_abs && !is_windows_drive_abs {
        return None;
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    let path = PathBuf::from(raw);
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        match path.components().next() {
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
            _ => return None,
        }
        if !path.is_absolute() {
            return None;
        }
    }
    Some(path)
}

/// Parse a Windows ConPTY / PowerShell `OSC 9;9;<path>` current working directory sequence.
pub(crate) fn parse_osc9_cwd(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"');
    validate_safe_cwd_path(trimmed)
}

/// Parse an `OSC 7` `file://host/path` URI safely into a local `PathBuf` per RFC 8089 §2.
pub(crate) fn parse_osc7_cwd(uri: &str) -> Option<PathBuf> {
    parse_osc7_cwd_for_host(uri, local_machine_hostname())
}

pub(crate) fn parse_osc7_cwd_for_host(uri: &str, local_hostname: Option<&str>) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
    let host_part = &rest[..slash_idx];
    if !is_local_osc7_host(host_part, local_hostname) {
        return None;
    }
    let raw_path = &rest[slash_idx..];
    if raw_path.is_empty() {
        return None;
    }

    let decoded = percent_decode_utf8(raw_path)?;
    if decoded.is_empty() || decoded.contains('\0') || decoded.chars().any(|c| c.is_control()) {
        return None;
    }

    #[cfg(windows)]
    let normalized = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':'
        {
            &decoded[1..]
        } else {
            decoded.as_str()
        }
    };
    #[cfg(not(windows))]
    let normalized = decoded.as_str();

    validate_safe_cwd_path(normalized)
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_interceptor(is_dark: bool) -> (ProtocolInterceptor, Arc<AtomicBool>, Arc<AtomicBool>) {
        let reporting = Arc::new(AtomicBool::new(false));
        let dark = Arc::new(AtomicBool::new(is_dark));
        let resize_reporting = Arc::new(AtomicBool::new(false));
        let modify_other_keys = Arc::new(AtomicU8::new(0));
        let size = Arc::new(Mutex::new(SessionSize::with_pixels(100, 30, 800, 480)));
        (
            ProtocolInterceptor::new(
                Arc::clone(&reporting),
                dark,
                Arc::clone(&resize_reporting),
                modify_other_keys,
                size,
            ),
            reporting,
            resize_reporting,
        )
    }

    #[test]
    fn tracks_dec_2026_synchronized_output_across_split_chunks() {
        let (mut interceptor, _, _) = make_interceptor(true);

        let r0 = interceptor.scan(b"hello world");
        assert!(!r0.suppress_wakeup);
        assert!(!r0.sync_ended);

        let r1 = interceptor.scan(b"prefix\x1b[?20");
        assert!(!r1.suppress_wakeup);
        let r2 = interceptor.scan(b"26hpartial frame data");
        assert!(r2.suppress_wakeup);
        assert!(!r2.sync_ended);

        let r3 = interceptor.scan(b"more partial frame data");
        assert!(r3.suppress_wakeup);

        let rq = interceptor.scan(b"\x1b[?2026$p");
        assert_eq!(rq.replies, vec![b"\x1b[?2026;1$y".to_vec()]);
        assert!(rq.suppress_wakeup);

        let r4 = interceptor.scan(b"final chunk\x1b[?2026l");
        assert!(!r4.suppress_wakeup);
        assert!(r4.sync_ended);

        let rq2 = interceptor.scan(b"\x1b[?2026$p");
        assert_eq!(rq2.replies, vec![b"\x1b[?2026;2$y".to_vec()]);
    }

    #[test]
    fn coalesces_transient_dectcem_cursor_hide_redraws() {
        let (mut interceptor, _, _) = make_interceptor(true);

        // Windows ConPTY / PSReadLine split redraw: chunk 1 hides cursor and rewrites line.
        let r1 = interceptor.scan(b"\x1b[?25l\x1b[1Gprompt> ");
        assert!(r1.suppress_wakeup);
        assert!(r1.defer_wakeup_for.is_some());
        assert!(!r1.sync_ended);

        // Chunk 2 (compound DECSET `?12;25h`) restores cursor -> immediate flush.
        let r2 = interceptor.scan(b"docker up\x1b[?12;25h");
        assert!(!r2.suppress_wakeup);
        assert!(r2.sync_ended);

        // Same-chunk hide + plain text + show (no cursor repositioning) flushes immediately.
        let r3 = interceptor.scan(b"\x1b[?25lredraw\x1b[?25h");
        assert!(!r3.suppress_wakeup);

        // Plain printable text flushes immediately (0 ms keystroke echo latency).
        let r4 = interceptor.scan(b"a");
        assert!(!r4.suppress_wakeup);
        assert!(r4.defer_wakeup_for.is_none());

        // Split ConPTY / Docker Compose cursor-up + follow-up text redraw without DECTCEM
        // coalesces both chunks into one deferred atomic frame so cursor never jumps rows.
        let r5 = interceptor.scan(b"\x1b[1A");
        assert!(r5.suppress_wakeup);
        assert!(r5.defer_wakeup_for.is_some());
        let r6 = interceptor.scan(b"[+] Building 0.2s\r\n");
        assert!(r6.suppress_wakeup);
        assert!(r6.defer_wakeup_for.is_some());
    }

    #[test]
    fn suppresses_conpty_same_chunk_dectcem_upward_cursor_jumps_until_return() {
        let (mut interceptor, _, _) = make_interceptor(true);

        // Simulate Windows ConPTY wrapping each BuildKit progress micro-flush in
        // `CSI ? 25 l ... CSI <row>;1 H ... CSI ? 25 h`:
        // Chunk 1 jumps cursor UP from resting row 5 to row 2.
        let mut c1 = interceptor.scan(b"\x1b[?25l\x1b[3;1H[+] Building 0.3s (1/2)\x1b[?25h");
        interceptor.finalize_chunk(&mut c1, 5, 2, false, false, 0);
        assert!(
            c1.suppress_wakeup,
            "same-chunk ?25l..?25h must not expose cursor jumped up to row 2"
        );
        assert!(c1.defer_wakeup_for.is_some());

        // Chunk 2 updates row 3 (still above resting row 5) -> remains suppressed.
        let mut c2 = interceptor.scan(b"\x1b[?25l\x1b[4;1H => [internal] load bake\x1b[?25h");
        interceptor.finalize_chunk(&mut c2, 2, 3, false, false, 0);
        assert!(
            c2.suppress_wakeup,
            "cursor still stranded on row 3 above anchor row 5 must stay suppressed"
        );

        // Chunk 3 returns cursor to resting row 5 -> anchor cleared.
        let mut c3 = interceptor.scan(b"\x1b[?25l\x1b[6;1H\x1b[?25h");
        interceptor.finalize_chunk(&mut c3, 3, 5, false, false, 0);
        assert!(interceptor.redraw_return_row.is_none());
        if RETURN_SETTLE_DELAY.is_zero() {
            assert!(!c3.suppress_wakeup);
        } else {
            assert!(c3.suppress_wakeup);
            assert!(c3.defer_wakeup_for.is_some());
        }

        // Normal append-only log streaming (row 5 -> row 6) paints immediately with zero deferral.
        let (mut fresh, _, _) = make_interceptor(true);
        let mut c4 = fresh.scan(b"embed-1 | 0 embedded here\r\n");
        fresh.finalize_chunk(&mut c4, 5, 6, false, false, 0);
        assert!(!c4.suppress_wakeup);
        assert!(c4.defer_wakeup_for.is_none());

        // Full-screen clear (`CSI 2 J` + `CSI H`) resets upward-jump deferral immediately.
        let mut c5 = interceptor.scan(b"\x1b[2J\x1b[H");
        interceptor.finalize_chunk(&mut c5, 6, 0, false, false, 0);
        assert!(interceptor.redraw_return_row.is_none());
        assert!(!c5.suppress_wakeup);

        // Same-row PowerShell/ConPTY key repeat (`a` and `Backspace`/`Delete` wrapped in
        // `?25l ... CUP/EL ... ?25h` without jumping upward) must flush immediately (0 ms lag).
        let (mut typing, _, _) = make_interceptor(true);
        let mut t1 = typing.scan(b"\x1b[?25l\x1b[2;15Ha\x1b[?25h");
        typing.finalize_chunk(&mut t1, 2, 2, false, false, 0);
        assert!(!t1.suppress_wakeup);
        let mut t2 = typing.scan(b"\x1b[?25l\x1b[2;14H\x1b[K\x1b[?25h");
        typing.finalize_chunk(&mut t2, 2, 2, false, false, 0);
        assert!(!t2.suppress_wakeup);
    }

    #[test]
    fn handles_dec_2027_decrqm_and_ris_reset() {
        let (mut interceptor, _, _) = make_interceptor(true);
        assert_eq!(
            interceptor.scan(b"\x1b[?2027$p").replies,
            vec![b"\x1b[?2027;2$y".to_vec()]
        );
        assert_eq!(
            interceptor.scan(b"\x1b[?2027h\x1b[?2027$p").replies,
            vec![b"\x1b[?2027;1$y".to_vec()]
        );
        assert_eq!(
            interceptor.scan(b"\x1b[?2027l\x1b[?2027$p").replies,
            vec![b"\x1b[?2027;2$y".to_vec()]
        );
        assert_eq!(
            interceptor.scan(b"\x1b[?2027h\x1bc\x1b[?2027$p").replies,
            vec![b"\x1b[?2027;2$y".to_vec()]
        );
    }

    #[test]
    fn handles_dec_2031_and_color_scheme_queries() {
        let (mut interceptor, reporting, _) = make_interceptor(true);
        assert!(!reporting.load(Ordering::Relaxed));

        let r1 = interceptor.scan(b"\x1b[?2031h\x1b[?2031$p\x1b[?996n");
        assert!(reporting.load(Ordering::Relaxed));
        assert_eq!(
            r1.replies,
            vec![b"\x1b[?2031;1$y".to_vec(), b"\x1b[?997;1n".to_vec()]
        );

        let (mut light_interceptor, _, _) = make_interceptor(false);
        let r2 = light_interceptor.scan(b"\x1b[?996n");
        assert_eq!(r2.replies, vec![b"\x1b[?997;2n".to_vec()]);
    }

    #[test]
    fn handles_dec_2048_in_band_resize_and_xtgettcap() {
        let (mut interceptor, _, resize_reporting) = make_interceptor(true);
        assert!(!resize_reporting.load(Ordering::Relaxed));

        // Enabling DEC 2048 immediately reports current rows;cols;height_px;width_px.
        let r1 = interceptor.scan(b"\x1b[?2048h\x1b[?2048$p");
        assert!(resize_reporting.load(Ordering::Relaxed));
        assert_eq!(
            r1.replies,
            vec![b"\x1b[48;30;100;480;800t".to_vec(), b"\x1b[?2048;1$y".to_vec()]
        );

        let r2 = interceptor.scan(b"\x1b[?2048l\x1b[?2048$p");
        assert!(!resize_reporting.load(Ordering::Relaxed));
        assert_eq!(r2.replies, vec![b"\x1b[?2048;2$y".to_vec()]);

        // XTGETTCAP query for RGB (524742), Tc (5463), and unknown cap FOO (464F4F).
        let r3 = interceptor.scan(b"\x1bP+q524742;5463;464f4f\x1b\\");
        assert_eq!(
            r3.replies,
            vec![
                format!("\x1bP1+r524742={}\x1b\\", hex_encode(b"8/8/8")).into_bytes(),
                b"\x1bP1+r5463\x1b\\".to_vec(),
                b"\x1bP0+r464F4F\x1b\\".to_vec(),
            ]
        );

        // XTVERSION (`CSI > 0 q` and `CSI > q`) reports Fjord version.
        let expected_ver = format!("\x1bP>|Fjord {}\x1b\\", env!("CARGO_PKG_VERSION")).into_bytes();
        let r4 = interceptor.scan(b"\x1b[>0q\x1b[>q");
        assert_eq!(r4.replies, vec![expected_ver.clone(), expected_ver]);
    }

    #[test]
    fn parses_osc7_cwd_and_osc133_prompt_marks() {
        let (mut interceptor, _, _) = make_interceptor(true);

        // OSC 7 with empty/localhost host and percent-encoded space, plus OSC 133;A/C/D.
        #[cfg(windows)]
        let (osc7_seq, expected_cwd, host_uri, empty_host_uri, expected_host_cwd) = (
            b"\x1b]7;file://localhost/C:/Users/alice/My%20Projects/fjord\x07\x1b]133;A\x1b\\\x1b]133;C\x07\x1b]133;D;0\x1b\\".as_slice(),
            PathBuf::from("C:/Users/alice/My Projects/fjord"),
            "file://MacBook.local/C:/Users/alice/code",
            "file:///C:/Users/alice/code",
            PathBuf::from("C:/Users/alice/code"),
        );
        #[cfg(not(windows))]
        let (osc7_seq, expected_cwd, host_uri, empty_host_uri, expected_host_cwd) = (
            b"\x1b]7;file://localhost/Users/alice/My%20Projects/fjord\x07\x1b]133;A\x1b\\\x1b]133;C\x07\x1b]133;D;0\x1b\\".as_slice(),
            PathBuf::from("/Users/alice/My Projects/fjord"),
            "file://MacBook.local/Users/alice/code",
            "file:///Users/alice/code",
            PathBuf::from("/Users/alice/code"),
        );

        let r = interceptor.scan(osc7_seq);
        assert_eq!(r.cwd, Some(expected_cwd));
        assert_eq!(
            r.prompt_events,
            vec![
                PromptMarkEvent::PromptStart { newlines_before: 0 },
                PromptMarkEvent::CommandStart { newlines_before: 0 },
                PromptMarkEvent::CommandEnd {
                    exit_code: Some(0),
                    newlines_before: 0,
                },
            ]
        );

        // RFC 8089 §2 host validation: accept matching local host, reject remote SSH hosts.
        assert_eq!(
            parse_osc7_cwd_for_host(host_uri, Some("MacBook.local")),
            Some(expected_host_cwd.clone())
        );
        assert_eq!(
            parse_osc7_cwd_for_host(empty_host_uri, Some("MacBook.local")),
            Some(expected_host_cwd)
        );
        assert!(
            parse_osc7_cwd_for_host("file://prod-db.example.com/var/lib", Some("MacBook.local"))
                .is_none()
        );
        #[cfg(windows)]
        assert!(
            parse_osc7_cwd_for_host("file://localhost/Users/alice/code", Some("localhost"))
                .is_none()
        );

        // Reject NUL-injected, UNC/network, traversal, or non-file OSC 7 paths.
        assert!(parse_osc7_cwd_for_host("http://example.com/tmp", Some("localhost")).is_none());
        assert!(parse_osc7_cwd_for_host("file://localhost/tmp%00evil", Some("localhost")).is_none());
        assert!(parse_osc7_cwd_for_host("file:////attacker.example/share", Some("localhost")).is_none());
        assert!(
            parse_osc7_cwd_for_host("file://localhost//attacker.example/share", Some("localhost"))
                .is_none()
        );
        assert!(parse_osc7_cwd_for_host("file://localhost/tmp/../etc", Some("localhost")).is_none());
    }

    #[test]
    fn parses_osc9_progress_and_notifications() {
        let (mut interceptor, _, _) = make_interceptor(true);

        let r1 = interceptor.scan(b"\x1b]9;4;1;42\x07");
        assert_eq!(r1.progress, Some(ProgressState::Normal(42)));

        let r2 = interceptor.scan(b"\x1b]9;4;2;90\x1b\\");
        assert_eq!(r2.progress, Some(ProgressState::Error(90)));

        let r3 = interceptor.scan(b"\x1b]9;4;3\x07");
        assert_eq!(r3.progress, Some(ProgressState::Indeterminate));

        let r4 = interceptor.scan(b"\x1b]9;4;0\x07");
        assert_eq!(r4.progress, Some(ProgressState::None));

        let r5 = interceptor.scan(b"\x1b]9;Build finished\x07\x1b]777;notify;Cargo;All tests passed\x1b\\");
        assert_eq!(
            r5.notifications,
            vec![
                TerminalNotification {
                    title: None,
                    body: "Build finished".to_string(),
                },
                TerminalNotification {
                    title: Some("Cargo".to_string()),
                    body: "All tests passed".to_string(),
                },
            ]
        );

        // OSC 9;9;<path> (Windows CWD reporting) updates cwd without creating a notification.
        let r6 = interceptor.scan(b"\x1b]9;9;C:\\Users\\Alice\\gpu_worker\x07");
        assert_eq!(r6.cwd, Some(PathBuf::from(r"C:\Users\Alice\gpu_worker")));
        assert!(r6.notifications.is_empty());

        // UNC, device, and traversal paths in OSC 9;9 must be rejected.
        assert!(parse_osc9_cwd(r"\\attacker.example\share").is_none());
        assert!(parse_osc9_cwd("//attacker.example/share").is_none());
        assert!(parse_osc9_cwd(r"\\?\UNC\attacker.example\share").is_none());
        assert!(parse_osc9_cwd(r"C:\Users\Alice\..\Admin").is_none());
        assert!(parse_osc9_cwd("relative/dir").is_none());
    }

    #[test]
    fn parses_osc99_single_and_chunked_base64_notifications() {
        let (mut interceptor, _, _) = make_interceptor(true);

        // Simple single-shot OSC 99 notification.
        let r1 = interceptor.scan(b"\x1b]99;;Deploy finished\x1b\\");
        assert_eq!(
            r1.notifications,
            vec![TerminalNotification {
                title: None,
                body: "Deploy finished".to_string(),
            }]
        );

        // Multi-chunk OSC 99 with title + base64-encoded body (`RG9uZSE=` = "Done!").
        let r2 = interceptor.scan(b"\x1b]99;i=job1:d=0:p=title;CI Build\x1b\\");
        assert!(r2.notifications.is_empty());
        let r3 = interceptor.scan(b"\x1b]99;i=job1:d=1:p=body:e=1;RG9uZSE=\x1b\\");
        assert_eq!(
            r3.notifications,
            vec![TerminalNotification {
                title: Some("CI Build".to_string()),
                body: "Done!".to_string(),
            }]
        );
    }

    #[test]
    fn handles_can_sub_aborts_c1_controls_and_ris_reset() {
        let (mut interceptor, color_rep, resize_rep) = make_interceptor(true);

        // Unterminated OSC aborted by CAN (0x18) must not swallow subsequent CSI / OSC sequences.
        let r1 = interceptor.scan(b"\x1b]0;broken-title\x18\x1b[?2031h\x1b[?2048h");
        assert!(color_rep.load(Ordering::Acquire));
        assert!(resize_rep.load(Ordering::Acquire));
        assert!(!r1.replies.is_empty());

        // UTF-8 continuation bytes (`0x90`, `0x9b`, `0x9c`, `0x9d`, `0x9f` in emojis & Cyrillic)
        // must never trigger false 8-bit C1 escape state transitions or truncate OSC payloads.
        let r2 = interceptor.scan("😀🚀🇸🇪 АЛМН ╝ \x1b]133;A\x07\x1b]9;Build ✨ ok\x07".as_bytes());
        assert_eq!(
            r2.prompt_events,
            vec![PromptMarkEvent::PromptStart { newlines_before: 0 }]
        );
        assert_eq!(
            r2.notifications,
            vec![TerminalNotification {
                title: None,
                body: "Build ✨ ok".to_string(),
            }]
        );

        // DECSTR (`CSI ! p`) resets DEC Mode 2027 and sync mode without dropping DEC 2031/2048.
        let r_decstr = interceptor.scan(b"\x1b[?2027h\x1b[!p\x1b[?2027$p");
        assert_eq!(r_decstr.replies, vec![b"\x1b[?2027;2$y".to_vec()]);
        assert!(color_rep.load(Ordering::Acquire));
        assert!(resize_rep.load(Ordering::Acquire));

        // RIS (`ESC c`) while inside DEC 2026 sync mode resets interceptor state cleanly.
        let r3 = interceptor.scan(b"\x1b[?2026hhello");
        assert!(r3.suppress_wakeup);
        let r4 = interceptor.scan(b"\x1bc");
        assert!(r4.had_ris_reset);
        assert!(r4.sync_ended);
        assert!(!color_rep.load(Ordering::Acquire));
        assert!(!resize_rep.load(Ordering::Acquire));

        // Interrupted OSC followed immediately by double-ESC + CSI still parses the CSI cleanly.
        let r5 = interceptor.scan(b"\x1b]0;broken\x1b\x1b[?2026h");
        assert!(r5.suppress_wakeup);
        let r6 = interceptor.scan(b"\x1b[?2026l\x1b[3J");
        assert!(r6.sync_ended);
        assert!(r6.had_erase_scrollback);

        // `CSI > 4 n` and `CSI > m` reset `modifyOtherKeys` back to 0.
        let _ = interceptor.scan(b"\x1b[>4;2m");
        assert_eq!(
            interceptor.scan(b"\x1b[?4m").replies,
            vec![b"\x1b[>4;2m".to_vec()]
        );
        let _ = interceptor.scan(b"\x1b[>4n");
        assert_eq!(
            interceptor.scan(b"\x1b[?4m").replies,
            vec![b"\x1b[>4;0m".to_vec()]
        );
        let _ = interceptor.scan(b"\x1b[>4;1m\x1b[>m");
        assert_eq!(
            interceptor.scan(b"\x1b[?4m").replies,
            vec![b"\x1b[>4;0m".to_vec()]
        );
    }

    #[test]
    fn handles_decscnm_reverse_video_and_readonly_xtwinops_size_queries() {
        let rev = Arc::new(AtomicBool::new(false));
        let size = Arc::new(Mutex::new(SessionSize::with_pixels(80, 24, 640, 384)));
        let mut interceptor = ProtocolInterceptor::with_local_cwd(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&rev),
            Arc::new(AtomicU8::new(0)),
            size,
            true,
        );

        // DECSCNM (?5 h/l) toggles reverse video and answers DECRQM (?5$p).
        assert_eq!(
            interceptor.scan(b"\x1b[?5$p").replies,
            vec![b"\x1b[?5;2$y".to_vec()]
        );
        let _ = interceptor.scan(b"\x1b[?5h");
        assert!(rev.load(Ordering::Acquire));
        assert_eq!(
            interceptor.scan(b"\x1b[?5$p").replies,
            vec![b"\x1b[?5;1$y".to_vec()]
        );
        // DECSTR (`CSI ! p`) resets DECSCNM back to normal video.
        let _ = interceptor.scan(b"\x1b[!p");
        assert!(!rev.load(Ordering::Acquire));
        assert_eq!(
            interceptor.scan(b"\x1b[?5$p").replies,
            vec![b"\x1b[?5;2$y".to_vec()]
        );

        // Read-only XTWINOPS size queries (`14t`, `16t`, `18t`).
        assert_eq!(
            interceptor.scan(b"\x1b[14t\x1b[16t\x1b[18t").replies,
            vec![
                b"\x1b[4;384;640t".to_vec(),
                b"\x1b[6;16;8t".to_vec(),
                b"\x1b[8;24;80t".to_vec(),
            ]
        );
        // Mutating resize and title-readback XTWINOPS must never reply.
        assert!(interceptor.scan(b"\x1b[8;50;120t\x1b[21t").replies.is_empty());
    }

    #[test]
    fn parses_osc7770_file_drop_and_auto_resets_on_alt_screen_exit_and_ris() {
        let (mut interceptor, _, _) = make_interceptor(true);

        // Opt in for BitTorrent files (BEL terminated).
        let r1 = interceptor.scan(b"\x1b]7770;file-drop=application/x-bittorrent\x07");
        assert_eq!(
            r1.file_drop_policy,
            Some(FileDropPolicy::AllowMimes(vec![
                "application/x-bittorrent".to_string()
            ]))
        );

        // Opt out cleanly (ST terminated).
        let r2 = interceptor.scan(b"\x1b]7770;file-drop=off\x1b\\");
        assert_eq!(r2.file_drop_policy, Some(FileDropPolicy::Disabled));

        // Wildcard and comma-separated MIME list.
        let r3 = interceptor.scan(b"\x1b]7770;file-drop=image/*,application/json\x07");
        assert_eq!(
            r3.file_drop_policy,
            Some(FileDropPolicy::AllowMimes(vec![
                "image/*".to_string(),
                "application/json".to_string(),
            ]))
        );

        // Leaving alt-screen auto-resets to Disabled.
        let r4 = interceptor.scan(b"\x1b[?1049l");
        assert_eq!(r4.file_drop_policy, Some(FileDropPolicy::Disabled));

        // RIS (`ESC c`) auto-resets to Disabled.
        let r5 = interceptor.scan(b"\x1bc");
        assert_eq!(r5.file_drop_policy, Some(FileDropPolicy::Disabled));
    }

    #[test]
    fn prepares_inline_file_drops_with_percent_encoding_base64_and_size_caps() {
        let policy = FileDropPolicy::AllowMimes(vec!["application/x-bittorrent".to_string()]);
        assert_eq!(
            policy.match_path(Path::new("/tmp/Ubuntu 24.04.TORRENT")),
            Some("application/x-bittorrent")
        );
        assert_eq!(policy.match_path(Path::new("/tmp/readme.txt")), None);

        let dir = std::env::temp_dir().join(format!(
            "fjord-osc7770-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let good = dir.join("My Movie (2025).torrent");
        let big = dir.join("huge.torrent");
        let other = dir.join("notes.txt");
        std::fs::write(&good, b"d8:announce1:xe").unwrap();
        std::fs::write(&big, vec![b'A'; 128]).unwrap();
        std::fs::write(&other, b"ignored").unwrap();

        let batch = prepare_inline_file_drops(&[good.clone(), big.clone(), other.clone()], &policy, 64);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(batch.uris.len(), 1);
        assert_eq!(batch.total_bytes, 15);
        assert_eq!(batch.oversized_count, 1);
        assert_eq!(
            batch.uris[0],
            "data:application/x-bittorrent;name=My%20Movie%20%282025%29.torrent;base64,ZDg6YW5ub3VuY2UxOnhl"
        );
    }
}
