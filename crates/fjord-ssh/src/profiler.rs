//! Low-overhead flight-recorder profiler shared across `fjord-ssh`, `fjord-term`, and `fjord-app`.
//!
//! Writes structured JSONL events (`latest.jsonl`) and a human-readable percentile summary
//! (`latest-summary.txt`) asynchronously on a dedicated background thread so network I/O,
//! VTE parsing, and GPU rendering are never blocked.
//!
//! When profiling is disabled, every instrumentation call reduces to a single relaxed
//! `AtomicBool::load` with zero allocations and zero syscalls. Never logs hostnames,
//! usernames, passwords, SSH keys, or terminal/clipboard contents.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;

const CHANNEL_CAPACITY: usize = 8_192;
const SUMMARY_FLUSH_INTERVAL: Duration = Duration::from_secs(3);
const MAX_EVENTS_PER_SESSION: usize = 80_000;
const MAX_SAMPLES_PER_SCOPE: usize = 32_768;

static GLOBAL_PROFILING: AtomicBool = AtomicBool::new(false);
static DROPPED_EVENTS: AtomicU64 = AtomicU64::new(0);
static OUTPUT_DIR_OVERRIDE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static WORKER: OnceLock<SyncSender<WorkerMsg>> = OnceLock::new();
static WORKER_START_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Structured event recorded to `latest.jsonl`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum ProfileEvent {
    Milestone {
        t_ms: u64,
        category: &'static str,
        stage: &'static str,
        detail: String,
    },
    Scope {
        t_ms: u64,
        scope: &'static str,
        us: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    SftpTransfer {
        t_ms: u64,
        direction: &'static str,
        bytes: u64,
        elapsed_ms: u64,
        throughput_mbps: f64,
        pipeline_depth: usize,
        retries: u8,
    },
    TermBatch {
        t_ms: u64,
        bytes: usize,
        parse_us: u64,
        sync_buffered: bool,
    },
    TermSnapshot {
        t_ms: u64,
        snapshot_us: u64,
        dirty_rows: usize,
        total_rows: usize,
    },
}

enum WorkerMsg {
    Event(ProfileEvent),
    Reset {
        dir: PathBuf,
        ack: mpsc::SyncSender<()>,
    },
    Flush {
        ack: mpsc::SyncSender<PathBuf>,
    },
}

/// Enable or disable process-wide flight-recorder profiling (`--profile`, `--probe`, or Settings).
pub fn set_global_profiling_enabled(enabled: bool) {
    if enabled {
        ensure_worker_started();
    }
    GLOBAL_PROFILING.store(enabled, Ordering::Release);
}

/// Returns `true` when flight-recorder profiling is enabled via API, CLI flag, or `FJORD_PROFILE=1`.
#[inline]
pub fn is_global_profiling_enabled() -> bool {
    if GLOBAL_PROFILING.load(Ordering::Relaxed) {
        return true;
    }
    static ENV_ENABLED: OnceLock<bool> = OnceLock::new();
    let from_env = *ENV_ENABLED.get_or_init(|| {
        std::env::var("FJORD_PROFILE").ok().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
    });
    if from_env {
        ensure_worker_started();
        GLOBAL_PROFILING.store(true, Ordering::Release);
        true
    } else {
        false
    }
}

/// Override the directory where `latest.jsonl` and `latest-summary.txt` are written.
/// Intended for headless probe runs and isolated tests.
pub fn set_output_dir(dir: Option<PathBuf>) {
    *OUTPUT_DIR_OVERRIDE
        .get_or_init(|| Mutex::new(None))
        .lock() = dir;
}

/// Default platform-standard directory for Fjord profile captures (`<logs_dir>/profiles`).
pub fn profiles_dir() -> PathBuf {
    if let Some(custom) = OUTPUT_DIR_OVERRIDE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .clone()
    {
        return custom;
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home.join("Library/Logs/Fjord/profiles");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = dirs::data_local_dir() {
            return local.join("Fjord").join("Logs").join("profiles");
        }
    }
    if let Some(state) = dirs::state_dir().or_else(dirs::data_local_dir) {
        return state.join("fjord").join("profiles");
    }
    std::env::temp_dir().join("fjord-profiles")
}

/// Path to the active JSONL flight-recorder stream.
pub fn latest_jsonl_path() -> PathBuf {
    profiles_dir().join("latest.jsonl")
}

/// Path to the human-readable percentile summary generated alongside `latest.jsonl`.
pub fn latest_summary_path() -> PathBuf {
    profiles_dir().join("latest-summary.txt")
}

/// Reset session counters, milestones, and output files synchronously.
pub fn reset_session() {
    ensure_worker_started();
    let dir = profiles_dir();
    if let Some(tx) = WORKER.get() {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if tx.send(WorkerMsg::Reset { dir, ack: ack_tx }).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

/// Flush all buffered JSONL events and write `latest-summary.txt` synchronously, returning its path.
pub fn flush_summary_sync() -> PathBuf {
    let fallback = latest_summary_path();
    let Some(tx) = WORKER.get() else {
        return fallback;
    };
    let (ack_tx, ack_rx) = mpsc::sync_channel(1);
    if tx.send(WorkerMsg::Flush { ack: ack_tx }).is_ok() {
        ack_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or(fallback)
    } else {
        fallback
    }
}

static EPOCH: OnceLock<Arc<Mutex<Instant>>> = OnceLock::new();

fn session_epoch() -> &'static Arc<Mutex<Instant>> {
    EPOCH.get_or_init(|| Arc::new(Mutex::new(Instant::now())))
}

#[inline]
fn elapsed_ms() -> u64 {
    session_epoch().lock().elapsed().as_millis() as u64
}

fn emit(ev: ProfileEvent) {
    if !is_global_profiling_enabled() {
        return;
    }
    ensure_worker_started();
    if let Some(tx) = WORKER.get()
        && tx.try_send(WorkerMsg::Event(ev)).is_err()
    {
        DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record a lifecycle milestone (e.g. `("ssh", "tcp_connect", "ms=4")`).
#[inline]
pub fn milestone(category: &'static str, stage: &'static str, detail: impl Into<String>) {
    if !is_global_profiling_enabled() {
        return;
    }
    emit(ProfileEvent::Milestone {
        t_ms: elapsed_ms(),
        category,
        stage,
        detail: detail.into(),
    });
}

/// Record a timed scope duration in microseconds.
#[inline]
pub fn record_scope(scope: &'static str, us: u64, detail: Option<String>) {
    if !is_global_profiling_enabled() {
        return;
    }
    emit(ProfileEvent::Scope {
        t_ms: elapsed_ms(),
        scope,
        us,
        detail,
    });
}

/// Record a completed SFTP transfer summary.
#[inline]
pub fn record_sftp_transfer(
    direction: &'static str,
    bytes: u64,
    elapsed_ms_val: u64,
    pipeline_depth: usize,
    retries: u8,
) {
    if !is_global_profiling_enabled() {
        return;
    }
    let mbps = if elapsed_ms_val > 0 {
        (bytes as f64 / (1024.0 * 1024.0)) / (elapsed_ms_val as f64 / 1000.0)
    } else {
        0.0
    };
    emit(ProfileEvent::SftpTransfer {
        t_ms: elapsed_ms(),
        direction,
        bytes,
        elapsed_ms: elapsed_ms_val,
        throughput_mbps: (mbps * 100.0).round() / 100.0,
        pipeline_depth,
        retries,
    });
}

/// Record a terminal byte-stream parse batch.
#[inline]
pub fn record_term_batch(bytes: usize, parse_us: u64, sync_buffered: bool) {
    if !is_global_profiling_enabled() {
        return;
    }
    emit(ProfileEvent::TermBatch {
        t_ms: elapsed_ms(),
        bytes,
        parse_us,
        sync_buffered,
    });
}

/// Record a terminal render snapshot build.
#[inline]
pub fn record_term_snapshot(snapshot_us: u64, dirty_rows: usize, total_rows: usize) {
    if !is_global_profiling_enabled() {
        return;
    }
    emit(ProfileEvent::TermSnapshot {
        t_ms: elapsed_ms(),
        snapshot_us,
        dirty_rows,
        total_rows,
    });
}

/// Zero-overhead-when-disabled RAII duration guard.
pub struct ProfileSpan {
    scope: &'static str,
    start: Option<Instant>,
    detail: Option<String>,
}

impl ProfileSpan {
    #[inline]
    pub fn new(scope: &'static str) -> Self {
        let start = if is_global_profiling_enabled() {
            Some(Instant::now())
        } else {
            None
        };
        Self {
            scope,
            start,
            detail: None,
        }
    }

    #[inline]
    pub fn set_detail(&mut self, detail: impl Into<String>) {
        if self.start.is_some() {
            self.detail = Some(detail.into());
        }
    }
}

impl Drop for ProfileSpan {
    #[inline]
    fn drop(&mut self) {
        if let Some(start) = self.start {
            let us = start.elapsed().as_micros() as u64;
            record_scope(self.scope, us, self.detail.take());
        }
    }
}

/// Create a scoped RAII profiler guard.
#[inline]
pub fn span(scope: &'static str) -> ProfileSpan {
    ProfileSpan::new(scope)
}

#[derive(Default)]
struct SessionAggregates {
    milestones: Vec<(u64, &'static str, &'static str, String)>,
    scopes: BTreeMap<&'static str, Vec<u64>>,
    sftp_transfers: Vec<(u64, &'static str, u64, u64, f64, usize, u8)>,
    term_batches: u64,
    term_bytes: u64,
    term_sync_buffered: u64,
    term_parse_us: Vec<u64>,
    term_snapshot_us: Vec<u64>,
    term_dirty_rows: Vec<u64>,
    events_written: usize,
}

impl SessionAggregates {
    fn clear(&mut self) {
        self.milestones.clear();
        self.scopes.clear();
        self.sftp_transfers.clear();
        self.term_batches = 0;
        self.term_bytes = 0;
        self.term_sync_buffered = 0;
        self.term_parse_us.clear();
        self.term_snapshot_us.clear();
        self.term_dirty_rows.clear();
        self.events_written = 0;
    }

    fn ingest(&mut self, ev: &ProfileEvent) {
        match ev {
            ProfileEvent::Milestone {
                t_ms,
                category,
                stage,
                detail,
            } => {
                if self.milestones.len() < 512 {
                    self.milestones.push((*t_ms, category, stage, detail.clone()));
                }
            }
            ProfileEvent::Scope { scope, us, .. } => {
                let entry = self.scopes.entry(scope).or_default();
                if entry.len() < MAX_SAMPLES_PER_SCOPE {
                    entry.push(*us);
                }
            }
            ProfileEvent::SftpTransfer {
                t_ms,
                direction,
                bytes,
                elapsed_ms,
                throughput_mbps,
                pipeline_depth,
                retries,
            } => {
                if self.sftp_transfers.len() < 256 {
                    self.sftp_transfers.push((
                        *t_ms,
                        direction,
                        *bytes,
                        *elapsed_ms,
                        *throughput_mbps,
                        *pipeline_depth,
                        *retries,
                    ));
                }
            }
            ProfileEvent::TermBatch {
                bytes,
                parse_us,
                sync_buffered,
                ..
            } => {
                self.term_batches += 1;
                self.term_bytes = self.term_bytes.saturating_add(*bytes as u64);
                if *sync_buffered {
                    self.term_sync_buffered += 1;
                }
                if self.term_parse_us.len() < MAX_SAMPLES_PER_SCOPE {
                    self.term_parse_us.push(*parse_us);
                }
            }
            ProfileEvent::TermSnapshot {
                snapshot_us,
                dirty_rows,
                ..
            } => {
                if self.term_snapshot_us.len() < MAX_SAMPLES_PER_SCOPE {
                    self.term_snapshot_us.push(*snapshot_us);
                }
                if self.term_dirty_rows.len() < MAX_SAMPLES_PER_SCOPE {
                    self.term_dirty_rows.push(*dirty_rows as u64);
                }
            }
        }
    }

    fn render_summary(&self) -> String {
        let mut out = String::new();
        let dropped = DROPPED_EVENTS.load(Ordering::Relaxed);
        out.push_str("=== Fjord Flight-Recorder Profile Summary ===\n");
        out.push_str(&format!(
            "OS: {}/{} | Events: {} | Dropped: {}\n\n",
            std::env::consts::OS,
            std::env::consts::ARCH,
            self.events_written,
            dropped,
        ));

        out.push_str("--- Startup & Lifecycle Milestones ---\n");
        if self.milestones.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for (t_ms, cat, stage, detail) in &self.milestones {
                if detail.is_empty() {
                    out.push_str(&format!("  [+{t_ms:>6}ms] {cat}.{stage}\n"));
                } else {
                    out.push_str(&format!("  [+{t_ms:>6}ms] {cat}.{stage}: {detail}\n"));
                }
            }
        }

        out.push_str("\n--- Scope Latency Summary (us) ---\n");
        if self.scopes.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for (scope, samples) in &self.scopes {
                let (p50, p95, p99, max, total_ms) = summarize_samples(samples);
                out.push_str(&format!(
                    "  {scope:<32} n={:<6} p50={:<7} p95={:<7} p99={:<7} max={:<7} total={:.2}ms\n",
                    samples.len(),
                    p50,
                    p95,
                    p99,
                    max,
                    total_ms
                ));
            }
        }

        out.push_str("\n--- SFTP Transfers ---\n");
        if self.sftp_transfers.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for (t_ms, dir, bytes, ms, mbps, depth, retries) in &self.sftp_transfers {
                out.push_str(&format!(
                    "  [+{t_ms:>6}ms] {dir:<8} bytes={bytes} elapsed={ms}ms throughput={mbps:.2}MiB/s pipeline={depth} retries={retries}\n"
                ));
            }
        }

        out.push_str("\n--- Terminal Pipeline ---\n");
        let (p50, p95, p99, pmax, _) = summarize_samples(&self.term_parse_us);
        let (s50, s95, s99, smax, _) = summarize_samples(&self.term_snapshot_us);
        let (d50, d95, _, dmax, _) = summarize_samples(&self.term_dirty_rows);
        out.push_str(&format!(
            "  Batches: {} | Bytes: {} | DEC2026 buffered: {}\n",
            self.term_batches, self.term_bytes, self.term_sync_buffered
        ));
        out.push_str(&format!(
            "  Parse(us):    n={} p50={} p95={} p99={} max={}\n",
            self.term_parse_us.len(),
            p50,
            p95,
            p99,
            pmax
        ));
        out.push_str(&format!(
            "  Snapshot(us): n={} p50={} p95={} p99={} max={}\n",
            self.term_snapshot_us.len(),
            s50,
            s95,
            s99,
            smax
        ));
        out.push_str(&format!(
            "  DirtyRows:    p50={} p95={} max={}\n",
            d50, d95, dmax
        ));

        out
    }
}

fn summarize_samples(samples: &[u64]) -> (u64, u64, u64, u64, f64) {
    if samples.is_empty() {
        return (0, 0, 0, 0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let p50 = sorted[n / 2];
    let p95 = sorted[((n - 1) * 95) / 100];
    let p99 = sorted[((n - 1) * 99) / 100];
    let max = sorted[n - 1];
    let sum: u64 = sorted.iter().copied().sum();
    (p50, p95, p99, max, sum as f64 / 1000.0)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing symlinked or non-directory profile path",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing symlinked profile directory",
            ));
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn open_private_truncate(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing symlinked or non-regular profile file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn write_summary_file(dir: &Path, agg: &SessionAggregates) -> PathBuf {
    let summary_path = dir.join("latest-summary.txt");
    let text = agg.render_summary();
    if let Ok(mut file) = open_private_truncate(&summary_path) {
        let _ = file.write_all(text.as_bytes());
        let _ = file.flush();
    }
    summary_path
}

fn ensure_worker_started() {
    if WORKER.get().is_some() {
        return;
    }
    let lock = WORKER_START_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock();
    if WORKER.get().is_some() {
        return;
    }

    let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(CHANNEL_CAPACITY);
    if WORKER.set(tx).is_err() {
        return;
    }

    let initial_dir = profiles_dir();
    let _ = std::thread::Builder::new()
        .name("fjord-profiler".to_string())
        .spawn(move || {
            let mut active_dir = initial_dir;
            let mut writer: Option<BufWriter<File>> = open_private_truncate(
                &active_dir.join("latest.jsonl"),
            )
            .ok()
            .map(|f| BufWriter::with_capacity(64 * 1024, f));
            let mut agg = SessionAggregates::default();
            let mut dirty = false;
            let mut last_flush = Instant::now();

            loop {
                let timeout = SUMMARY_FLUSH_INTERVAL
                    .saturating_sub(last_flush.elapsed())
                    .max(Duration::from_millis(50));
                match rx.recv_timeout(timeout) {
                    Ok(WorkerMsg::Event(ev)) => {
                        agg.ingest(&ev);
                        if agg.events_written < MAX_EVENTS_PER_SESSION
                            && let Some(ref mut w) = writer
                            && let Ok(line) = serde_json::to_string(&ev)
                            && writeln!(w, "{line}").is_ok()
                        {
                            agg.events_written += 1;
                        }
                        dirty = true;
                    }
                    Ok(WorkerMsg::Reset { dir, ack }) => {
                        if let Some(ref mut w) = writer {
                            let _ = w.flush();
                        }
                        active_dir = dir;
                        *session_epoch().lock() = Instant::now();
                        DROPPED_EVENTS.store(0, Ordering::Relaxed);
                        agg.clear();
                        writer = open_private_truncate(&active_dir.join("latest.jsonl"))
                            .ok()
                            .map(|f| BufWriter::with_capacity(64 * 1024, f));
                        let _ = write_summary_file(&active_dir, &agg);
                        dirty = false;
                        last_flush = Instant::now();
                        let _ = ack.send(());
                    }
                    Ok(WorkerMsg::Flush { ack }) => {
                        if let Some(ref mut w) = writer {
                            let _ = w.flush();
                        }
                        let path = write_summary_file(&active_dir, &agg);
                        dirty = false;
                        last_flush = Instant::now();
                        let _ = ack.send(path);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        if let Some(ref mut w) = writer {
                            let _ = w.flush();
                        }
                        let _ = write_summary_file(&active_dir, &agg);
                        break;
                    }
                }

                if dirty && last_flush.elapsed() >= SUMMARY_FLUSH_INTERVAL {
                    if let Some(ref mut w) = writer {
                        let _ = w.flush();
                    }
                    let _ = write_summary_file(&active_dir, &agg);
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_samples_computes_percentiles_and_total() {
        assert_eq!(summarize_samples(&[]), (0, 0, 0, 0, 0.0));
        let (p50, p95, p99, max, total_ms) =
            summarize_samples(&[100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]);
        assert_eq!(p50, 600);
        assert_eq!(p95, 900);
        assert_eq!(p99, 900);
        assert_eq!(max, 1000);
        assert!((total_ms - 5.5).abs() < 0.001);
    }

    #[test]
    fn summary_render_includes_all_sections() {
        let mut agg = SessionAggregates::default();
        agg.ingest(&ProfileEvent::Milestone {
            t_ms: 12,
            category: "ssh",
            stage: "auth_ok",
            detail: "method=password".to_string(),
        });
        agg.ingest(&ProfileEvent::Scope {
            t_ms: 14,
            scope: "ssh.kex",
            us: 4_200,
            detail: None,
        });
        agg.ingest(&ProfileEvent::SftpTransfer {
            t_ms: 40,
            direction: "upload",
            bytes: 1_048_576,
            elapsed_ms: 20,
            throughput_mbps: 50.0,
            pipeline_depth: 32,
            retries: 0,
        });
        agg.ingest(&ProfileEvent::TermBatch {
            t_ms: 50,
            bytes: 4096,
            parse_us: 120,
            sync_buffered: false,
        });
        agg.ingest(&ProfileEvent::TermSnapshot {
            t_ms: 52,
            snapshot_us: 340,
            dirty_rows: 3,
            total_rows: 30,
        });
        agg.events_written = 5;

        let summary = agg.render_summary();
        assert!(summary.contains("--- Startup & Lifecycle Milestones ---"));
        assert!(summary.contains("ssh.auth_ok"));
        assert!(summary.contains("--- Scope Latency Summary (us) ---"));
        assert!(summary.contains("ssh.kex"));
        assert!(summary.contains("--- SFTP Transfers ---"));
        assert!(summary.contains("throughput=50.00MiB/s"));
        assert!(summary.contains("--- Terminal Pipeline ---"));
        assert!(summary.contains("Bytes: 4096"));
    }
}
