//! Opt-in, non-blocking performance telemetry logger (`perf.jsonl`).
//!
//! Can be activated at startup via Settings (`perf_profiler_enabled`), the
//! `--features perf-log` build flag, or `FJORD_PERF_LOG=1` (or a custom file
//! path), and can be toggled live at runtime via [`set_enabled`] without
//! restarting Fjord. When disabled, every call reduces to a single relaxed
//! atomic load with zero syscalls and zero allocations.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHANNEL_CAPACITY: usize = 4_096;
const SUMMARY_INTERVAL: Duration = Duration::from_secs(5);
const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_SPIKE_US: u64 = 8_000; // 8.0 ms (120Hz frame budget)
const MAX_SAMPLES_PER_SCOPE_WINDOW: usize = 16_384;

static ENABLED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static SENDER: OnceLock<SyncSender<PerfMsg>> = OnceLock::new();
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static START_LOCK: Mutex<()> = Mutex::new(());

enum PerfMsg {
    Sample {
        scope: &'static str,
        us: u64,
        spike_threshold_us: u64,
        detail: Option<String>,
    },
    Marker(&'static str),
    Flush,
    Clear,
}

#[inline]
pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn log_path() -> Option<&'static PathBuf> {
    LOG_PATH.get()
}

pub fn display_log_path() -> PathBuf {
    LOG_PATH
        .get()
        .cloned()
        .or_else(resolve_configured_path)
        .unwrap_or_else(default_log_path)
}

pub fn log_file_size_bytes() -> Option<u64> {
    fs::metadata(display_log_path()).ok().map(|m| m.len())
}

fn default_log_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home.join("Library/Logs/Fjord/perf.jsonl");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = dirs::data_local_dir() {
            return local.join("Fjord").join("Logs").join("perf.jsonl");
        }
    }
    if let Some(state) = dirs::state_dir().or_else(dirs::data_local_dir) {
        return state.join("fjord").join("perf.jsonl");
    }
    std::env::temp_dir().join("fjord-perf.jsonl")
}

fn resolve_configured_path() -> Option<PathBuf> {
    if let Ok(val) = std::env::var("FJORD_PERF_LOG") {
        let trimmed = val.trim();
        if trimmed.is_empty()
            || trimmed == "0"
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return None;
        }
        if trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
            || trimmed.eq_ignore_ascii_case("on")
        {
            return Some(default_log_path());
        }
        return Some(PathBuf::from(trimmed));
    }

    if cfg!(feature = "perf-log") {
        return Some(default_log_path());
    }

    None
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn open_append_writer(path: &Path) -> Option<BufWriter<fs::File>> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= MAX_LOG_FILE_BYTES
    {
        let prev = path.with_extension("prev.jsonl");
        let _ = fs::rename(path, prev);
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(file) => Some(BufWriter::with_capacity(64 * 1024, file)),
        Err(err) => {
            tracing::warn!(path = %path.display(), "Failed to open perf log: {err}");
            None
        }
    }
}

fn ensure_worker_started(path: PathBuf) -> bool {
    if SENDER.get().is_some() {
        return true;
    }
    let _guard = START_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if SENDER.get().is_some() {
        return true;
    }

    let Some(mut writer) = open_append_writer(&path) else {
        return false;
    };

    let (tx, rx) = mpsc::sync_channel::<PerfMsg>(CHANNEL_CAPACITY);
    let _ = LOG_PATH.set(path.clone());
    if SENDER.set(tx).is_err() {
        return true;
    }

    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let build_mode = if cfg!(feature = "perf-log") {
        "perf-log"
    } else if std::env::var("FJORD_PERF_LOG").is_ok() {
        "env"
    } else {
        "settings"
    };
    let pid = std::process::id();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let version = env!("CARGO_PKG_VERSION");
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    let worker_path = path.clone();
    let _ = std::thread::Builder::new()
        .name("fjord-perf-log".to_string())
        .spawn(move || {
            let start_line = serde_json::json!({
                "ts_ms": now_unix_ms(),
                "kind": "session_start",
                "version": version,
                "profile": build_profile,
                "mode": build_mode,
                "os": os,
                "arch": arch,
                "cpus": cpus,
                "pid": pid,
            });
            let _ = writeln!(writer, "{start_line}");
            let _ = writer.flush();

            let mut buckets: BTreeMap<&'static str, Vec<u64>> = BTreeMap::new();
            let mut last_summary = Instant::now();

            loop {
                let remaining = SUMMARY_INTERVAL.saturating_sub(last_summary.elapsed());
                match rx.recv_timeout(remaining.max(Duration::from_millis(50))) {
                    Ok(PerfMsg::Sample {
                        scope,
                        us,
                        spike_threshold_us,
                        detail,
                    }) => {
                        let entry = buckets.entry(scope).or_default();
                        if entry.len() < MAX_SAMPLES_PER_SCOPE_WINDOW {
                            entry.push(us);
                        }
                        if us >= spike_threshold_us {
                            let line = serde_json::json!({
                                "ts_ms": now_unix_ms(),
                                "kind": "spike",
                                "scope": scope,
                                "us": us,
                                "ms": (us as f64) / 1000.0,
                                "detail": detail,
                            });
                            let _ = writeln!(writer, "{line}");
                        }
                    }
                    Ok(PerfMsg::Marker(event)) => {
                        let line = serde_json::json!({
                            "ts_ms": now_unix_ms(),
                            "kind": "marker",
                            "event": event,
                        });
                        let _ = writeln!(writer, "{line}");
                        let _ = writer.flush();
                    }
                    Ok(PerfMsg::Flush) => {
                        flush_summary(&mut writer, &mut buckets, last_summary.elapsed());
                        last_summary = Instant::now();
                        let _ = writer.flush();
                    }
                    Ok(PerfMsg::Clear) => {
                        buckets.clear();
                        DROPPED.store(0, Ordering::Relaxed);
                        let _ = writer.flush();
                        let prev = worker_path.with_extension("prev.jsonl");
                        let _ = fs::remove_file(prev);
                        if let Ok(trunc) = OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .open(&worker_path)
                        {
                            drop(trunc);
                        }
                        if let Some(reopened) = open_append_writer(&worker_path) {
                            writer = reopened;
                            if is_enabled() {
                                let line = serde_json::json!({
                                    "ts_ms": now_unix_ms(),
                                    "kind": "marker",
                                    "event": "log_cleared",
                                });
                                let _ = writeln!(writer, "{line}");
                                let _ = writer.flush();
                            }
                        }
                        last_summary = Instant::now();
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        flush_summary(&mut writer, &mut buckets, last_summary.elapsed());
                        let _ = writer.flush();
                        break;
                    }
                }

                if last_summary.elapsed() >= SUMMARY_INTERVAL {
                    flush_summary(&mut writer, &mut buckets, last_summary.elapsed());
                    last_summary = Instant::now();
                    let _ = writer.flush();
                }
            }
        });

    tracing::info!(path = %path.display(), "Performance telemetry enabled");
    true
}

/// Initialize the background perf logger early at startup if `perf-log` feature or `FJORD_PERF_LOG` is active.
pub fn init() {
    let Some(path) = resolve_configured_path() else {
        return;
    };
    if ensure_worker_started(path) {
        ENABLED.store(true, Ordering::Release);
    }
}

/// Enable or disable performance profiling live at runtime (used by Settings → Updates → Diagnostics).
pub fn set_enabled(enabled: bool) {
    let was_enabled = ENABLED.load(Ordering::Acquire);
    if enabled {
        let path = display_log_path();
        if ensure_worker_started(path) {
            ENABLED.store(true, Ordering::Release);
            if !was_enabled
                && let Some(tx) = SENDER.get()
            {
                let _ = tx.try_send(PerfMsg::Marker("profiler_enabled"));
            }
        }
    } else if was_enabled {
        ENABLED.store(false, Ordering::Release);
        if let Some(tx) = SENDER.get() {
            let _ = tx.try_send(PerfMsg::Flush);
            let _ = tx.try_send(PerfMsg::Marker("profiler_disabled"));
        }
    }
}

/// Clear `perf.jsonl` (and rotated `perf.prev.jsonl`).
pub fn clear_log() {
    if let Some(tx) = SENDER.get() {
        let _ = tx.try_send(PerfMsg::Clear);
    } else {
        let path = display_log_path();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("prev.jsonl"));
    }
}

/// Open Finder / Explorer / file manager pointing at `perf.jsonl` (or its parent directory).
pub fn reveal_log_in_file_manager() {
    let path = display_log_path();
    let parent = path.parent().map(Path::to_path_buf);
    if let Some(dir) = &parent {
        let _ = fs::create_dir_all(dir);
    }

    #[cfg(target_os = "macos")]
    {
        if path.exists() {
            let _ = std::process::Command::new("open")
                .arg("-R")
                .arg(&path)
                .spawn();
        } else if let Some(dir) = parent {
            let _ = std::process::Command::new("open").arg(dir).spawn();
        }
    }

    #[cfg(target_os = "windows")]
    {
        if path.exists() {
            let _ = std::process::Command::new("explorer")
                .arg(format!("/select,{}", path.display()))
                .spawn();
        } else if let Some(dir) = parent {
            let _ = std::process::Command::new("explorer").arg(dir).spawn();
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(dir) = parent {
            let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
        }
    }
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn flush_summary(
    writer: &mut BufWriter<fs::File>,
    buckets: &mut BTreeMap<&'static str, Vec<u64>>,
    elapsed: Duration,
) {
    let dropped = DROPPED.swap(0, Ordering::Relaxed);
    if buckets.is_empty() && dropped == 0 {
        return;
    }
    let mut scopes = serde_json::Map::new();
    for (scope, samples) in buckets.iter_mut() {
        if samples.is_empty() {
            continue;
        }
        samples.sort_unstable();
        let count = samples.len();
        let sum_us: u64 = samples.iter().copied().sum();
        let max_us = *samples.last().unwrap_or(&0);
        scopes.insert(
            (*scope).to_string(),
            serde_json::json!({
                "n": count,
                "p50_us": percentile(samples, 0.50),
                "p95_us": percentile(samples, 0.95),
                "p99_us": percentile(samples, 0.99),
                "max_us": max_us,
                "total_ms": ((sum_us as f64) / 1000.0 * 100.0).round() / 100.0,
            }),
        );
        samples.clear();
    }
    if scopes.is_empty() && dropped == 0 {
        return;
    }
    let line = serde_json::json!({
        "ts_ms": now_unix_ms(),
        "kind": "summary",
        "window_s": (elapsed.as_secs_f64() * 100.0).round() / 100.0,
        "dropped": dropped,
        "scopes": scopes,
    });
    let _ = writeln!(writer, "{line}");
}

#[inline]
pub fn record_us(scope: &'static str, us: u64, spike_threshold_us: u64, detail: Option<String>) {
    if !is_enabled() {
        return;
    }
    if let Some(tx) = SENDER.get()
        && tx
            .try_send(PerfMsg::Sample {
                scope,
                us,
                spike_threshold_us,
                detail,
            })
            .is_err()
    {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn flush() {
    if !is_enabled() {
        return;
    }
    if let Some(tx) = SENDER.get() {
        let _ = tx.try_send(PerfMsg::Flush);
    }
}

/// Zero-overhead-when-disabled RAII duration guard.
pub struct ScopeGuard {
    scope: &'static str,
    spike_threshold_us: u64,
    start: Option<Instant>,
    detail: Option<String>,
}

impl ScopeGuard {
    #[inline]
    pub fn new(scope: &'static str) -> Self {
        Self::with_threshold(scope, DEFAULT_SPIKE_US)
    }

    #[inline]
    pub fn with_threshold(scope: &'static str, spike_threshold_us: u64) -> Self {
        let start = if is_enabled() {
            Some(Instant::now())
        } else {
            None
        };
        Self {
            scope,
            spike_threshold_us,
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

impl Drop for ScopeGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(start) = self.start {
            let us = start.elapsed().as_micros() as u64;
            record_us(
                self.scope,
                us,
                self.spike_threshold_us,
                if us >= self.spike_threshold_us {
                    self.detail.take()
                } else {
                    None
                },
            );
        }
    }
}

#[inline]
pub fn span(scope: &'static str) -> ScopeGuard {
    ScopeGuard::new(scope)
}

#[inline]
pub fn span_with_threshold(scope: &'static str, spike_threshold_us: u64) -> ScopeGuard {
    ScopeGuard::with_threshold(scope, spike_threshold_us)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_handles_empty_single_and_sorted_slices() {
        assert_eq!(percentile(&[], 0.95), 0);
        assert_eq!(percentile(&[42], 0.99), 42);
        let data = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(percentile(&data, 0.50), 60);
        assert_eq!(percentile(&data, 0.95), 100);
    }
}
