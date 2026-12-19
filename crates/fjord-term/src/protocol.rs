//! Lightweight streaming escape-sequence scanner for modern terminal protocol extensions
//! that complement `alacritty_terminal` (starting with DEC mode 2026 synchronized output).

use std::time::{Duration, Instant};

/// Upper bound on how long a synchronized output frame (`DEC 2026`) may defer UI wakeups,
/// ensuring a buggy or stalled remote application can never freeze terminal rendering.
const SYNC_OUTPUT_MAX_DURATION: Duration = Duration::from_millis(150);

/// Maximum parameter buffer length for CSI sequences inspected by the interceptor.
const MAX_CSI_BUF: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanState {
    Ground,
    Esc,
    Csi,
}

/// Result produced after scanning one incoming PTY/SSH byte chunk.
#[derive(Debug, Default)]
pub(crate) struct ScanOutcome {
    /// Replies to write back to the PTY/SSH transport (e.g. `DECRQM` responses).
    pub replies: Vec<Vec<u8>>,
    /// True when the terminal is currently inside an active, non-expired `DEC 2026` sync block
    /// and intermediate UI wakeups should be suppressed.
    pub suppress_wakeup: bool,
    /// True if a `DEC 2026` sync block ended during this chunk (force immediate UI flush).
    pub sync_ended: bool,
}

/// Stateful byte-stream scanner that handles escape sequences split across arbitrary read chunks.
pub(crate) struct ProtocolInterceptor {
    state: ScanState,
    csi_buf: Vec<u8>,
    sync_active: bool,
    sync_started_at: Option<Instant>,
}

impl Default for ProtocolInterceptor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolInterceptor {
    pub(crate) fn new() -> Self {
        Self {
            state: ScanState::Ground,
            csi_buf: Vec::with_capacity(MAX_CSI_BUF),
            sync_active: false,
            sync_started_at: None,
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
                        // CSI final byte reached.
                        self.handle_csi(b, now, &mut outcome);
                        self.csi_buf.clear();
                        self.state = ScanState::Ground;
                    } else if self.csi_buf.len() < MAX_CSI_BUF {
                        self.csi_buf.push(b);
                    } else {
                        // Oversized CSI sequence; abandon tracking cleanly.
                        self.csi_buf.clear();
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
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_dec_2026_synchronized_output_across_split_chunks() {
        let mut interceptor = ProtocolInterceptor::new();

        // Plain text does not suppress wakeup.
        let r0 = interceptor.scan(b"hello world");
        assert!(!r0.suppress_wakeup);
        assert!(!r0.sync_ended);

        // Split `CSI ? 2026 h` across two chunks.
        let r1 = interceptor.scan(b"prefix\x1b[?20");
        assert!(!r1.suppress_wakeup);
        let r2 = interceptor.scan(b"26hpartial frame data");
        assert!(r2.suppress_wakeup);
        assert!(!r2.sync_ended);

        // Intermediate plain chunk inside sync block remains suppressed.
        let r3 = interceptor.scan(b"more partial frame data");
        assert!(r3.suppress_wakeup);

        // DECRQM while active reports status 1 (set).
        let rq = interceptor.scan(b"\x1b[?2026$p");
        assert_eq!(rq.replies, vec![b"\x1b[?2026;1$y".to_vec()]);
        assert!(rq.suppress_wakeup);

        // End synchronized output (`CSI ? 2026 l`) flushes immediately.
        let r4 = interceptor.scan(b"final chunk\x1b[?2026l");
        assert!(!r4.suppress_wakeup);
        assert!(r4.sync_ended);

        // DECRQM after end reports status 2 (reset).
        let rq2 = interceptor.scan(b"\x1b[?2026$p");
        assert_eq!(rq2.replies, vec![b"\x1b[?2026;2$y".to_vec()]);
    }
}
