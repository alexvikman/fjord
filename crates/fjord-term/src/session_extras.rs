//! Live plain-text session logging and regex output trigger engine.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::{Regex, RegexBuilder};

use crate::RgbColor;

const MAX_TRIGGER_REGEX_BYTES: usize = 512 * 1024;
const MAX_TRIGGER_LINE_LEN: usize = 4096;
const TRIGGER_NOTIFY_COOLDOWN: Duration = Duration::from_secs(2);

/// Validate a user-entered trigger regex pattern with the same complexity cap used at runtime.
pub fn validate_trigger_regex(pattern: &str) -> Result<(), String> {
    if pattern.trim().is_empty() {
        return Err("Pattern cannot be empty".to_string());
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_TRIGGER_REGEX_BYTES)
        .build()
        .map(|_| ())
        .map_err(|err| format!("Invalid regex: {err}"))
}

/// Action triggered when live terminal output matches a configured regex rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerActionKind {
    /// Emit a background desktop notification.
    Notify,
    /// Ring the terminal bell (respecting configured bell mode).
    Bell,
    /// Highlight matching spans directly inside the terminal grid.
    Highlight,
}

impl TriggerActionKind {
    pub fn from_config(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bell" => Self::Bell,
            "highlight" => Self::Highlight,
            _ => Self::Notify,
        }
    }

    pub const fn as_config_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Bell => "bell",
            Self::Highlight => "highlight",
        }
    }
}

/// Runtime specification for a single output trigger rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerRuleSpec {
    pub name: String,
    pub pattern: String,
    pub action: TriggerActionKind,
    pub color: Option<RgbColor>,
    pub enabled: bool,
}

/// Event emitted when a live `Notify` or `Bell` trigger matches a line of terminal output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerMatchEvent {
    pub rule_name: String,
    pub action: TriggerActionKind,
    pub matched_line: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum StripState {
    #[default]
    Ground,
    Esc,
    /// Consumes the final byte of 3-byte ISO-2022 charset / DEC line-attribute sequences
    /// (e.g. `ESC ( B`, `ESC ) 0`, `ESC # 8`) so `'B'`/`'0'`/`'8'` never leak into logs/triggers.
    EscIntermediate,
    Csi,
    Osc,
    OscEsc,
    StringSeq,
    StringEsc,
}

/// Lightweight streaming ANSI escape sequence stripper that converts raw PTY/SSH output into
/// clean plain text across arbitrary chunk boundaries.
#[derive(Debug, Default)]
pub(crate) struct AnsiPlainTextFilter {
    state: StripState,
}

impl AnsiPlainTextFilter {
    pub(crate) fn filter(&mut self, input: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(input.len());
        let mut idx = 0usize;
        while idx < input.len() {
            // Fast slice-copy over contiguous printable / UTF-8 / LF / TAB runs in Ground state.
            if self.state == StripState::Ground {
                let start = idx;
                while idx < input.len() {
                    let b = input[idx];
                    if b >= 0x20 || b == b'\n' || b == b'\t' {
                        if b == 0x7f {
                            break;
                        }
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if idx > start {
                    out.extend_from_slice(&input[start..idx]);
                }
                if idx >= input.len() {
                    break;
                }
                let b = input[idx];
                idx += 1;
                if b == 0x1b {
                    self.state = StripState::Esc;
                }
                continue;
            }

            let b = input[idx];
            idx += 1;
            // CAN (0x18) / SUB (0x1A) abort any active escape/control sequence immediately.
            if b == 0x18 || b == 0x1a {
                self.state = StripState::Ground;
                continue;
            }
            match self.state {
                StripState::Ground => unreachable!(),
                StripState::Esc => match b {
                    b'[' => self.state = StripState::Csi,
                    b']' => self.state = StripState::Osc,
                    b'P' | b'X' | b'^' | b'_' => self.state = StripState::StringSeq,
                    0x20..=0x2f => self.state = StripState::EscIntermediate,
                    0x1b => self.state = StripState::Esc,
                    _ => self.state = StripState::Ground,
                },
                StripState::EscIntermediate => {
                    if (0x20..=0x2f).contains(&b) {
                        // Additional intermediate bytes; remain in EscIntermediate.
                    } else if b == 0x1b {
                        self.state = StripState::Esc;
                    } else {
                        self.state = StripState::Ground;
                    }
                }
                StripState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        self.state = StripState::Ground;
                    } else if b == 0x1b {
                        self.state = StripState::Esc;
                    }
                }
                StripState::Osc => {
                    if b == 0x07 {
                        self.state = StripState::Ground;
                    } else if b == 0x1b {
                        self.state = StripState::OscEsc;
                    }
                }
                StripState::OscEsc => {
                    if b == b'\\' {
                        self.state = StripState::Ground;
                    } else if b == 0x1b {
                        self.state = StripState::Esc;
                    } else if b == b'[' {
                        self.state = StripState::Csi;
                    } else if b == b']' {
                        self.state = StripState::Osc;
                    } else if matches!(b, b'P' | b'X' | b'^' | b'_') {
                        self.state = StripState::StringSeq;
                    } else if (0x20..=0x2f).contains(&b) {
                        self.state = StripState::EscIntermediate;
                    } else {
                        self.state = StripState::Ground;
                    }
                }
                StripState::StringSeq => {
                    if b == 0x1b {
                        self.state = StripState::StringEsc;
                    }
                }
                StripState::StringEsc => {
                    if b == b'\\' {
                        self.state = StripState::Ground;
                    } else if b == 0x1b {
                        self.state = StripState::Esc;
                    } else if b == b'[' {
                        self.state = StripState::Csi;
                    } else if b == b']' {
                        self.state = StripState::Osc;
                    } else if matches!(b, b'P' | b'X' | b'^' | b'_') {
                        self.state = StripState::StringSeq;
                    } else if (0x20..=0x2f).contains(&b) {
                        self.state = StripState::EscIntermediate;
                    } else {
                        self.state = StripState::Ground;
                    }
                }
            }
        }
    }
}

/// Hard byte cap per live session log file (256 MiB) to prevent disk exhaustion from runaway output.
const MAX_SESSION_LOG_BYTES: u64 = 256 * 1024 * 1024;

/// Format a Unix epoch second count into `YYYY-MM-DDTHH:MM:SSZ` (UTC) without external date crates.
pub(crate) fn format_utc_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Real-time plain-text session transcript writer.
pub(crate) struct SessionLogger {
    path: PathBuf,
    writer: std::io::BufWriter<std::fs::File>,
    filter: AnsiPlainTextFilter,
    scratch: Vec<u8>,
    bytes_written: u64,
    cap_reached: bool,
    timestamps: bool,
    at_line_start: bool,
    finished: bool,
}

impl SessionLogger {
    pub(crate) fn open_with_options(
        path: PathBuf,
        session_label: &str,
        timestamps: bool,
    ) -> std::io::Result<Self> {
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to log session over a symlink or non-regular file",
            ));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&path)?;
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing non-regular session log target",
            ));
        }
        let initial_len = fmeta.len();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        let mut writer = std::io::BufWriter::new(file);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let iso = format_utc_iso8601(ts);
        let header = format!(
            "--- Fjord session log started ({}, {iso}, unix={ts}) ---\n",
            fjord_ssh::sanitize_terminal_text(session_label)
        );
        let _ = writer.write_all(header.as_bytes());
        let _ = writer.flush();
        Ok(Self {
            path,
            writer,
            filter: AnsiPlainTextFilter::default(),
            scratch: Vec::with_capacity(4096),
            bytes_written: initial_len.saturating_add(header.len() as u64),
            cap_reached: initial_len >= MAX_SESSION_LOG_BYTES,
            timestamps,
            at_line_start: true,
            finished: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn write_marker(&mut self, note: &str) {
        if self.cap_reached || self.finished {
            return;
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let iso = format_utc_iso8601(ts);
        let prefix = if self.at_line_start { "" } else { "\n" };
        let line = format!(
            "{prefix}--- Fjord: {} ({iso}) ---\n",
            fjord_ssh::sanitize_terminal_text(note)
        );
        if self.writer.write_all(line.as_bytes()).is_ok() {
            self.bytes_written = self.bytes_written.saturating_add(line.len() as u64);
            self.at_line_start = true;
            let _ = self.writer.flush();
        }
    }

    fn write_bounded(&mut self, bytes: &[u8]) -> bool {
        let remaining = MAX_SESSION_LOG_BYTES.saturating_sub(self.bytes_written) as usize;
        if remaining == 0 {
            self.cap_reached = true;
            let _ = writeln!(
                self.writer,
                "\n--- Fjord session log paused (reached 256 MiB safety limit) ---"
            );
            let _ = self.writer.flush();
            return false;
        }
        let to_write = &bytes[..bytes.len().min(remaining)];
        if self.writer.write_all(to_write).is_ok() {
            self.bytes_written = self.bytes_written.saturating_add(to_write.len() as u64);
            if to_write.len() < bytes.len() || self.bytes_written >= MAX_SESSION_LOG_BYTES {
                self.cap_reached = true;
                let _ = writeln!(
                    self.writer,
                    "\n--- Fjord session log paused (reached 256 MiB safety limit) ---"
                );
                let _ = self.writer.flush();
                return false;
            }
            return true;
        }
        false
    }

    pub(crate) fn write_chunk(&mut self, raw: &[u8]) {
        if self.cap_reached || self.finished {
            return;
        }
        self.filter.filter(raw, &mut self.scratch);
        if self.scratch.is_empty() {
            return;
        }

        if !self.timestamps {
            let mut buf = std::mem::take(&mut self.scratch);
            let had_nl = buf.contains(&b'\n');
            if let Some(&last) = buf.last() {
                self.at_line_start = last == b'\n';
            }
            if self.write_bounded(&buf) && had_nl {
                let _ = self.writer.flush();
            }
            buf.clear();
            self.scratch = buf;
            return;
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let stamp = format!("[{}] ", format_utc_iso8601(ts));
        let stamp_bytes = stamp.as_bytes();

        let mut buf = std::mem::take(&mut self.scratch);
        let mut idx = 0usize;
        let mut flushed_nl = false;
        while idx < buf.len() {
            if self.at_line_start {
                if !self.write_bounded(stamp_bytes) {
                    break;
                }
                self.at_line_start = false;
            }
            let next_nl = buf[idx..].iter().position(|&b| b == b'\n');
            let end = match next_nl {
                Some(rel) => idx + rel + 1,
                None => buf.len(),
            };
            if !self.write_bounded(&buf[idx..end]) {
                break;
            }
            if next_nl.is_some() {
                self.at_line_start = true;
                flushed_nl = true;
            }
            idx = end;
        }
        if flushed_nl {
            let _ = self.writer.flush();
        }
        buf.clear();
        self.scratch = buf;
    }

    pub(crate) fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            if !self.cap_reached {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let iso = format_utc_iso8601(ts);
                let prefix = if self.at_line_start { "" } else { "\n" };
                let _ = writeln!(
                    self.writer,
                    "{prefix}--- Fjord session log ended ({iso}, unix={ts}) ---"
                );
            }
        }
        let _ = self.writer.flush();
    }
}

struct CompiledTrigger {
    name: String,
    regex: Regex,
    action: TriggerActionKind,
    color: RgbColor,
    last_fired: Option<Instant>,
}

/// Per-terminal compiled trigger set for live stream alerts and visible-row highlighting.
#[derive(Default)]
pub(crate) struct TriggerEngine {
    stream_rules: Vec<CompiledTrigger>,
    highlight_rules: Vec<CompiledTrigger>,
    filter: AnsiPlainTextFilter,
    plain_scratch: Vec<u8>,
    utf8_carry: Vec<u8>,
    line_buf: String,
}

impl TriggerEngine {
    pub(crate) fn set_rules(&mut self, specs: &[TriggerRuleSpec]) {
        self.stream_rules.clear();
        self.highlight_rules.clear();
        self.utf8_carry.clear();
        self.line_buf.clear();

        for spec in specs.iter().take(64) {
            if !spec.enabled || spec.pattern.trim().is_empty() {
                continue;
            }
            let Ok(regex) = RegexBuilder::new(&spec.pattern)
                .size_limit(MAX_TRIGGER_REGEX_BYTES)
                .build()
            else {
                continue;
            };
            let compiled = CompiledTrigger {
                name: if spec.name.trim().is_empty() {
                    spec.pattern.clone()
                } else {
                    spec.name.clone()
                },
                regex,
                action: spec.action,
                color: spec.color.unwrap_or(RgbColor::new(224, 108, 117)),
                last_fired: None,
            };
            if spec.action == TriggerActionKind::Highlight {
                self.highlight_rules.push(compiled);
            } else {
                self.stream_rules.push(compiled);
            }
        }
    }

    #[inline]
    pub(crate) fn has_stream_rules(&self) -> bool {
        !self.stream_rules.is_empty()
    }

    #[inline]
    pub(crate) fn has_highlight_rules(&self) -> bool {
        !self.highlight_rules.is_empty()
    }

    /// Scan a raw PTY/SSH output chunk against enabled `Notify` and `Bell` triggers.
    pub(crate) fn scan_stream_chunk(&mut self, raw: &[u8], out: &mut Vec<TriggerMatchEvent>) {
        if self.stream_rules.is_empty() || raw.is_empty() {
            return;
        }
        self.filter.filter(raw, &mut self.plain_scratch);
        if self.plain_scratch.is_empty() {
            return;
        }
        // Reassemble multi-byte UTF-8 sequences split across chunk boundaries so non-ASCII
        // trigger patterns never see spurious replacement characters.
        let mut combined;
        let bytes: &[u8] = if self.utf8_carry.is_empty() {
            &self.plain_scratch
        } else {
            combined = std::mem::take(&mut self.utf8_carry);
            combined.extend_from_slice(&self.plain_scratch);
            &combined
        };

        let now = Instant::now();
        let mut slice = bytes;
        while !slice.is_empty() {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    process_plain_text(&mut self.stream_rules, &mut self.line_buf, valid, now, out);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&slice[..valid_up_to]).unwrap_or("");
                        process_plain_text(
                            &mut self.stream_rules,
                            &mut self.line_buf,
                            valid,
                            now,
                            out,
                        );
                    }
                    if let Some(invalid_len) = err.error_len() {
                        // Permanently invalid UTF-8 byte sequence: advance past it.
                        slice = &slice[valid_up_to + invalid_len..];
                    } else {
                        // Incomplete multi-byte UTF-8 tail at end of chunk: carry to next chunk.
                        self.utf8_carry.extend_from_slice(&slice[valid_up_to..]);
                        break;
                    }
                }
            }
        }
    }

    /// Find all highlight matches `(start_byte, end_byte, color)` on a single visible row string.
    pub(crate) fn collect_row_highlights(
        &self,
        row_text: &str,
        out: &mut Vec<(usize, usize, RgbColor)>,
    ) {
        out.clear();
        if self.highlight_rules.is_empty() || row_text.is_empty() {
            return;
        }
        for rule in &self.highlight_rules {
            for m in rule.regex.find_iter(row_text) {
                if m.start() < m.end() {
                    out.push((m.start(), m.end(), rule.color));
                    if out.len() >= 32 {
                        return;
                    }
                }
            }
        }
    }
}

fn process_plain_text(
    stream_rules: &mut [CompiledTrigger],
    line_buf: &mut String,
    text: &str,
    now: Instant,
    out: &mut Vec<TriggerMatchEvent>,
) {
    for ch in text.chars() {
        if ch == '\n' {
            let trimmed = line_buf.trim();
            if !trimmed.is_empty() {
                for rule in stream_rules.iter_mut() {
                    if let Some(prev) = rule.last_fired
                        && now.saturating_duration_since(prev) < TRIGGER_NOTIFY_COOLDOWN
                    {
                        continue;
                    }
                    if rule.regex.is_match(trimmed) {
                        rule.last_fired = Some(now);
                        let snippet: String = fjord_ssh::sanitize_terminal_text(trimmed)
                            .chars()
                            .take(180)
                            .collect();
                        out.push(TriggerMatchEvent {
                            rule_name: rule.name.clone(),
                            action: rule.action,
                            matched_line: snippet,
                        });
                        if out.len() >= 4 {
                            break;
                        }
                    }
                }
            }
            line_buf.clear();
        } else if line_buf.len() < MAX_TRIGGER_LINE_LEN {
            line_buf.push(ch);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_filter_strips_csi_and_osc_across_chunks() {
        let mut filter = AnsiPlainTextFilter::default();
        let mut out = Vec::new();
        let mut combined = String::new();

        for chunk in [
            b"\x1b[1;31mERROR\x1b".as_slice(),
            b"[0m\x1b(B: pod \x1b]0;title\x07crash".as_slice(),
            b"ed\r\n".as_slice(),
        ] {
            filter.filter(chunk, &mut out);
            combined.push_str(&String::from_utf8_lossy(&out));
        }
        assert_eq!(combined, "ERROR: pod crashed\n");
    }

    #[test]
    fn trigger_engine_matches_stream_and_highlights_with_cooldown() {
        let mut engine = TriggerEngine::default();
        engine.set_rules(&[
            TriggerRuleSpec {
                name: "Deploy Done".into(),
                pattern: r"Deploy complete".into(),
                action: TriggerActionKind::Notify,
                color: None,
                enabled: true,
            },
            TriggerRuleSpec {
                name: "Errors".into(),
                pattern: r"FATAL|OOMKilled".into(),
                action: TriggerActionKind::Highlight,
                color: Some(RgbColor::new(224, 108, 117)),
                enabled: true,
            },
        ]);

        let mut events = Vec::new();
        engine.scan_stream_chunk(b"\x1b[32mDeploy complete!\x1b[0m\r\n", &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].rule_name, "Deploy Done");
        assert_eq!(events[0].action, TriggerActionKind::Notify);

        // Cooldown prevents flooding on immediate duplicate line.
        events.clear();
        engine.scan_stream_chunk(b"Deploy complete again\n", &mut events);
        assert!(events.is_empty());

        let mut hl = Vec::new();
        engine.collect_row_highlights("pod worker-1 status OOMKilled (FATAL)", &mut hl);
        assert_eq!(hl.len(), 2);
    }

    #[test]
    fn ansi_filter_recovers_from_interrupted_osc_and_triggers_handle_split_utf8() {
        let mut filter = AnsiPlainTextFilter::default();
        let mut out = Vec::new();
        // Unterminated OSC interrupted by CSI must not swallow subsequent plain text.
        filter.filter(b"\x1b]0;broken\x1b[31mALERT\n", &mut out);
        assert_eq!(String::from_utf8_lossy(&out), "ALERT\n");

        // Multi-byte UTF-8 trigger pattern (`Deploy 🚀 klar`) split mid-codepoint across chunks.
        let mut engine = TriggerEngine::default();
        engine.set_rules(&[TriggerRuleSpec {
            name: "Rocket".into(),
            pattern: "Deploy 🚀 klar".into(),
            action: TriggerActionKind::Notify,
            color: None,
            enabled: true,
        }]);
        let full = "Deploy 🚀 klar\n".as_bytes();
        let split = "Deploy ".len() + 2; // cuts right inside the 4-byte 🚀 UTF-8 sequence
        let mut events = Vec::new();
        engine.scan_stream_chunk(&full[..split], &mut events);
        assert!(events.is_empty());
        engine.scan_stream_chunk(&full[split..], &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].rule_name, "Rocket");
    }

    #[test]
    fn session_logger_writes_utc_timestamps_markers_and_footer_across_split_chunks() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_767_225_599), "2025-12-31T23:59:59Z");

        let path = std::env::temp_dir().join(format!(
            "fjord-session-log-ts-test-{}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let mut logger = SessionLogger::open_with_options(path.clone(), "prod@web01", true)
            .expect("open timestamped session logger");
        logger.write_chunk(b"\x1b[32mhello ");
        logger.write_chunk(b"world\x1b[0m\nsecond line");
        logger.write_marker("Reconnecting SSH session");
        logger.write_chunk(b"back online\n");
        logger.finish();

        let text = std::fs::read_to_string(&path).expect("read log");
        let _ = std::fs::remove_file(&path);

        assert!(text.contains("--- Fjord session log started (prod@web01, "));
        assert!(text.contains("] hello world\n"));
        assert!(text.contains("] second line\n--- Fjord: Reconnecting SSH session ("));
        assert!(text.contains("] back online\n"));
        assert!(text.contains("--- Fjord session log ended ("));
    }
}
