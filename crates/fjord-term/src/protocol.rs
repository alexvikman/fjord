//! Lightweight streaming escape-sequence scanner for modern terminal protocol extensions:
//! - DEC mode 2026 (`CSI ? 2026 h/l` & `DECRQM`) synchronized rendering
//! - DEC mode 2031 (`CSI ? 2031 h/l`, `DECRQM`, `CSI ? 996 n`) light/dark color scheme reporting
//! - OSC 7 (`file://host/path`) current working directory tracking
//! - OSC 133 (`A/B/C/D`) semantic shell prompt & command marks

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Upper bound on how long a synchronized output frame (`DEC 2026`) may defer UI wakeups,
/// ensuring a buggy or stalled remote application can never freeze terminal rendering.
const SYNC_OUTPUT_MAX_DURATION: Duration = Duration::from_millis(150);

/// Maximum parameter buffer length for CSI sequences inspected by the interceptor.
const MAX_CSI_BUF: usize = 32;

/// Maximum payload length for OSC sequences inspected by the interceptor.
const MAX_OSC_BUF: usize = 4096;

/// Maximum single APC G graphics chunk size (4 MiB).
const MAX_APC_BUF: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanState {
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    ApcStart,
    ApcG,
    ApcEsc,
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

/// Semantic shell integration event parsed from `OSC 133`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PromptMarkEvent {
    /// `OSC 133;A` — prompt start.
    PromptStart,
    /// `OSC 133;C` — command execution started.
    CommandStart,
    /// `OSC 133;D` — command finished.
    CommandEnd,
}

/// Result produced after scanning one incoming PTY/SSH byte chunk.
#[derive(Debug, Default)]
pub(crate) struct ScanOutcome {
    /// Replies to write back to the PTY/SSH transport (e.g. `DECRQM` / `CSI ? 997 n` responses).
    pub replies: Vec<Vec<u8>>,
    /// True when the terminal is currently inside an active, non-expired `DEC 2026` sync block
    /// and intermediate UI wakeups should be suppressed.
    pub suppress_wakeup: bool,
    /// True if a `DEC 2026` sync block ended during this chunk (force immediate UI flush).
    pub sync_ended: bool,
    /// Updated local current working directory from `OSC 7`, if reported in this chunk.
    pub cwd: Option<PathBuf>,
    /// Semantic prompt/command events from `OSC 133` observed in this chunk.
    pub prompt_events: Vec<PromptMarkEvent>,
    /// Complete `APC G` inline graphics command payloads (`ESC _ G <payload> ESC \`).
    pub graphics_commands: Vec<Vec<u8>>,
    /// Updated tab progress state from `OSC 9;4`.
    pub progress: Option<ProgressState>,
    /// Desktop notifications emitted via `OSC 9` / `OSC 777`.
    pub notifications: Vec<TerminalNotification>,
}

/// Format a DEC 2031 / CSI ? 997 n color scheme notification (`1` = dark, `2` = light).
pub(crate) fn format_color_scheme_report(is_dark: bool) -> &'static [u8] {
    if is_dark {
        b"\x1b[?997;1n"
    } else {
        b"\x1b[?997;2n"
    }
}

/// Stateful byte-stream scanner that handles escape sequences split across arbitrary read chunks.
pub(crate) struct ProtocolInterceptor {
    state: ScanState,
    csi_buf: Vec<u8>,
    osc_buf: Vec<u8>,
    apc_buf: Vec<u8>,
    sync_active: bool,
    sync_started_at: Option<Instant>,
    color_scheme_reporting: Arc<AtomicBool>,
    is_dark_theme: Arc<AtomicBool>,
}

impl ProtocolInterceptor {
    pub(crate) fn new(
        color_scheme_reporting: Arc<AtomicBool>,
        is_dark_theme: Arc<AtomicBool>,
    ) -> Self {
        Self {
            state: ScanState::Ground,
            csi_buf: Vec::with_capacity(MAX_CSI_BUF),
            osc_buf: Vec::with_capacity(256),
            apc_buf: Vec::new(),
            sync_active: false,
            sync_started_at: None,
            color_scheme_reporting,
            is_dark_theme,
        }
    }

    /// Returns `true` if a synchronized update block is active and within its watchdog window.
    pub(crate) fn is_sync_suppressed(&mut self, now: Instant) -> bool {
        if !self.sync_active {
            return false;
        }
        if let Some(started) = self.sync_started_at
            && now.saturating_duration_since(started) >= SYNC_OUTPUT_MAX_DURATION
        {
            self.sync_active = false;
            self.sync_started_at = None;
            return false;
        }
        true
    }

    /// Scan an incoming PTY/SSH output chunk.
    ///
    /// Fast path: when in `Ground` state and the chunk contains no `ESC` (`0x1b`), this returns
    /// in a single slice scan with zero allocations.
    pub(crate) fn scan(&mut self, chunk: &[u8]) -> ScanOutcome {
        let now = Instant::now();
        let mut outcome = ScanOutcome::default();

        if self.state == ScanState::Ground && !chunk.contains(&0x1b) {
            outcome.suppress_wakeup = self.is_sync_suppressed(now);
            return outcome;
        }

        for &b in chunk {
            match self.state {
                ScanState::Ground => {
                    if b == 0x1b {
                        self.state = ScanState::Esc;
                    }
                }
                ScanState::Esc => {
                    if b == b'[' {
                        self.csi_buf.clear();
                        self.state = ScanState::Csi;
                    } else if b == b']' {
                        self.osc_buf.clear();
                        self.state = ScanState::Osc;
                    } else if b == b'_' {
                        self.state = ScanState::ApcStart;
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::Csi => {
                    if b == 0x1b {
                        self.csi_buf.clear();
                        self.state = ScanState::Esc;
                    } else if (0x40..=0x7e).contains(&b) {
                        self.handle_csi(b, now, &mut outcome);
                        self.csi_buf.clear();
                        self.state = ScanState::Ground;
                    } else if self.csi_buf.len() < MAX_CSI_BUF {
                        self.csi_buf.push(b);
                    } else {
                        self.csi_buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::Osc => {
                    if b == 0x07 {
                        // BEL terminates OSC.
                        self.handle_osc(&mut outcome);
                        self.osc_buf.clear();
                        self.state = ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = ScanState::OscEsc;
                    } else if self.osc_buf.len() < MAX_OSC_BUF {
                        self.osc_buf.push(b);
                    } else {
                        // Oversized OSC payload; drop safely.
                        self.osc_buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::OscEsc => {
                    if b == b'\\' {
                        // ST (`ESC \`) terminates OSC.
                        self.handle_osc(&mut outcome);
                        self.osc_buf.clear();
                        self.state = ScanState::Ground;
                    } else if b == b'[' {
                        self.osc_buf.clear();
                        self.csi_buf.clear();
                        self.state = ScanState::Csi;
                    } else if b == b']' {
                        self.osc_buf.clear();
                        self.state = ScanState::Osc;
                    } else {
                        self.osc_buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::ApcStart => {
                    if b == b'G' {
                        self.apc_buf.clear();
                        self.state = ScanState::ApcG;
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::ApcG => {
                    if b == 0x1b {
                        self.state = ScanState::ApcEsc;
                    } else if self.apc_buf.len() < MAX_APC_BUF {
                        self.apc_buf.push(b);
                    } else {
                        self.apc_buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::ApcEsc => {
                    if b == b'\\' {
                        outcome.graphics_commands.push(std::mem::take(&mut self.apc_buf));
                        self.state = ScanState::Ground;
                    } else if b == b'[' {
                        self.apc_buf.clear();
                        self.csi_buf.clear();
                        self.state = ScanState::Csi;
                    } else if b == b']' {
                        self.apc_buf.clear();
                        self.osc_buf.clear();
                        self.state = ScanState::Osc;
                    } else if b == b'_' {
                        self.apc_buf.clear();
                        self.state = ScanState::ApcStart;
                    } else {
                        self.apc_buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
            }
        }

        outcome.suppress_wakeup = !outcome.sync_ended && self.is_sync_suppressed(now);
        outcome
    }

    fn handle_csi(&mut self, final_byte: u8, now: Instant, outcome: &mut ScanOutcome) {
        match (self.csi_buf.as_slice(), final_byte) {
            // DEC mode 2026: begin synchronized update (`CSI ? 2026 h`)
            (b"?2026", b'h') => {
                self.sync_active = true;
                self.sync_started_at = Some(now);
            }
            // DEC mode 2026: end synchronized update (`CSI ? 2026 l`)
            (b"?2026", b'l') => {
                if self.sync_active {
                    self.sync_active = false;
                    self.sync_started_at = None;
                    outcome.sync_ended = true;
                }
            }
            // DECRQM query for DEC mode 2026 (`CSI ? 2026 $ p`)
            (b"?2026$", b'p') => {
                let ps = if self.sync_active { b'1' } else { b'2' };
                outcome
                    .replies
                    .push(vec![0x1b, b'[', b'?', b'2', b'0', b'2', b'6', b';', ps, b'$', b'y']);
            }
            // DEC mode 2031: enable live light/dark color scheme notifications
            (b"?2031", b'h') => {
                self.color_scheme_reporting.store(true, Ordering::Release);
            }
            // DEC mode 2031: disable live light/dark color scheme notifications
            (b"?2031", b'l') => {
                self.color_scheme_reporting.store(false, Ordering::Release);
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
            _ => {}
        }
    }

    fn handle_osc(&mut self, outcome: &mut ScanOutcome) {
        let Ok(payload) = std::str::from_utf8(&self.osc_buf) else {
            return;
        };
        let Some((code, body)) = payload.split_once(';') else {
            return;
        };

        match code {
            // OSC 7: Current working directory (`file://<host>/<percent-encoded-path>`)
            "7" => {
                if let Some(path) = parse_osc7_cwd(body) {
                    outcome.cwd = Some(path);
                }
            }
            // OSC 9: Progress bar (`9;4;<state>[;<pct>]`) or desktop notification (`9;<message>`)
            "9" => {
                if let Some(rest) = body.strip_prefix("4;") {
                    if let Some(state) = parse_osc9_progress(rest) {
                        outcome.progress = Some(state);
                    }
                } else if body == "4" {
                    outcome.progress = Some(ProgressState::None);
                } else {
                    let clean = sanitize_notification_text(body, 256);
                    if !clean.is_empty() && outcome.notifications.len() < 4 {
                        outcome.notifications.push(TerminalNotification {
                            title: None,
                            body: clean,
                        });
                    }
                }
            }
            // OSC 133: Semantic prompt / command marks
            "133" => {
                let kind = body.split(';').next().unwrap_or("");
                match kind {
                    "A" => outcome.prompt_events.push(PromptMarkEvent::PromptStart),
                    "C" => outcome.prompt_events.push(PromptMarkEvent::CommandStart),
                    "D" => outcome.prompt_events.push(PromptMarkEvent::CommandEnd),
                    _ => {}
                }
            }
            // OSC 777: Desktop notification (`777;notify;<title>;<body>`)
            "777" => {
                if let Some(rest) = body.strip_prefix("notify;") {
                    let (raw_title, raw_body) = rest.split_once(';').unwrap_or(("", rest));
                    let title = sanitize_notification_text(raw_title, 128);
                    let msg = sanitize_notification_text(raw_body, 256);
                    if (!msg.is_empty() || !title.is_empty()) && outcome.notifications.len() < 4 {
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
            _ => {}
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
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}'
                )
        })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse an `OSC 7` `file://host/path` URI safely into a `PathBuf`.
pub(crate) fn parse_osc7_cwd(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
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

    Some(PathBuf::from(normalized))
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

    fn make_interceptor(is_dark: bool) -> (ProtocolInterceptor, Arc<AtomicBool>) {
        let reporting = Arc::new(AtomicBool::new(false));
        let dark = Arc::new(AtomicBool::new(is_dark));
        (
            ProtocolInterceptor::new(Arc::clone(&reporting), dark),
            reporting,
        )
    }

    #[test]
    fn tracks_dec_2026_synchronized_output_across_split_chunks() {
        let (mut interceptor, _) = make_interceptor(true);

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
    fn handles_dec_2031_and_color_scheme_queries() {
        let (mut interceptor, reporting) = make_interceptor(true);
        assert!(!reporting.load(Ordering::Relaxed));

        let r1 = interceptor.scan(b"\x1b[?2031h\x1b[?2031$p\x1b[?996n");
        assert!(reporting.load(Ordering::Relaxed));
        assert_eq!(
            r1.replies,
            vec![b"\x1b[?2031;1$y".to_vec(), b"\x1b[?997;1n".to_vec()]
        );

        let (mut light_interceptor, _) = make_interceptor(false);
        let r2 = light_interceptor.scan(b"\x1b[?996n");
        assert_eq!(r2.replies, vec![b"\x1b[?997;2n".to_vec()]);
    }

    #[test]
    fn parses_osc7_cwd_and_osc133_prompt_marks() {
        let (mut interceptor, _) = make_interceptor(true);

        // OSC 7 with percent-encoded space, terminated by BEL; plus OSC 133;A and 133;C with ST.
        let r = interceptor.scan(
            b"\x1b]7;file://MacBook.local/Users/alice/My%20Projects/fjord\x07\x1b]133;A\x1b\\\x1b]133;C\x07\x1b]133;D;0\x1b\\",
        );
        assert_eq!(
            r.cwd,
            Some(PathBuf::from("/Users/alice/My Projects/fjord"))
        );
        assert_eq!(
            r.prompt_events,
            vec![
                PromptMarkEvent::PromptStart,
                PromptMarkEvent::CommandStart,
                PromptMarkEvent::CommandEnd,
            ]
        );

        // Reject NUL-injected or non-file OSC 7 paths.
        assert!(parse_osc7_cwd("http://example.com/tmp").is_none());
        assert!(parse_osc7_cwd("file://host/tmp%00evil").is_none());
    }

    #[test]
    fn parses_osc9_progress_and_notifications() {
        let (mut interceptor, _) = make_interceptor(true);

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
    }
}
