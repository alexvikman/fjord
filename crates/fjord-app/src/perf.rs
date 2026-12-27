//! Opt-in, non-blocking performance telemetry logger (`perf.jsonl`).
//!
//! Can be activated at startup via Settings (`perf_profiler_enabled`), the
//! `--features perf-log` build flag, or `FJORD_PERF_LOG=1` (or a custom file
//! path), and can be toggled live at runtime via [`set_enabled`] without
//! restarting Fjord. When disabled, every call reduces to a single relaxed
//! atomic load with zero syscalls and zero allocations.

use std::collections::BTreeMap;
use std::fs;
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
    crate::diagnostics::logs_dir().join("perf.jsonl")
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

fn open_append_writer(path: &Path) -> Option<(BufWriter<fs::File>, u64)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && meta.len() >= MAX_LOG_FILE_BYTES
    {
        let prev = path.with_extension("prev.jsonl");
        let _ = fs::rename(path, prev);
    }
    match crate::diagnostics::open_private_append_file(path) {
        Ok(file) => {
            let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
            Some((BufWriter::with_capacity(64 * 1024, file), bytes))
        }
        Err(err) => {
            let display_path = crate::diagnostics::shorten_path_for_debug(path);
            tracing::warn!(path = %display_path, "Failed to open perf log: {err}");
            None
        }
    }
}

fn write_perf_line(
    writer: &mut BufWriter<fs::File>,
    bytes_written: &mut u64,
    worker_path: &Path,
    line: &str,
) {
    let added = line.len() as u64 + 1;
    if bytes_written.saturating_add(added) >= MAX_LOG_FILE_BYTES {
        let _ = writer.flush();
        if let Ok(meta) = fs::symlink_metadata(worker_path)
            && meta.file_type().is_file()
        {
            let prev = worker_path.with_extension("prev.jsonl");
            let _ = fs::rename(worker_path, prev);
        }
        if let Some((reopened, size)) = open_append_writer(worker_path) {
            *writer = reopened;
            *bytes_written = size;
        }
    }
    if writeln!(writer, "{line}").is_ok() {
        *bytes_written = bytes_written.saturating_add(added);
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

    let Some((mut writer, mut bytes_written)) = open_append_writer(&path) else {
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
            })
            .to_string();
            write_perf_line(&mut writer, &mut bytes_written, &worker_path, &start_line);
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
                            })
                            .to_string();
                            write_perf_line(&mut writer, &mut bytes_written, &worker_path, &line);
                        }
                    }
                    Ok(PerfMsg::Marker(event)) => {
                        let line = serde_json::json!({
                            "ts_ms": now_unix_ms(),
                            "kind": "marker",
                            "event": event,
                        })
                        .to_string();
                        write_perf_line(&mut writer, &mut bytes_written, &worker_path, &line);
                        let _ = writer.flush();
                    }
                    Ok(PerfMsg::Flush) => {
                        flush_summary(
                            &mut writer,
                            &mut bytes_written,
                            &worker_path,
                            &mut buckets,
                            last_summary.elapsed(),
                        );
                        last_summary = Instant::now();
                        let _ = writer.flush();
                    }
                    Ok(PerfMsg::Clear) => {
                        buckets.clear();
                        DROPPED.store(0, Ordering::Relaxed);
                        let _ = writer.flush();
                        let prev = worker_path.with_extension("prev.jsonl");
                        if fs::symlink_metadata(&prev).is_ok_and(|m| m.file_type().is_file()) {
                            let _ = fs::remove_file(&prev);
                        }
                        if fs::symlink_metadata(&worker_path).is_ok_and(|m| m.file_type().is_file())
                        {
                            let _ = fs::remove_file(&worker_path);
                        }
                        if let Some((reopened, size)) = open_append_writer(&worker_path) {
                            writer = reopened;
                            bytes_written = size;
                            if is_enabled() {
                                let line = serde_json::json!({
                                    "ts_ms": now_unix_ms(),
                                    "kind": "marker",
                                    "event": "log_cleared",
                                })
                                .to_string();
                                write_perf_line(
                                    &mut writer,
                                    &mut bytes_written,
                                    &worker_path,
                                    &line,
                                );
                                let _ = writer.flush();
                            }
                        }
                        last_summary = Instant::now();
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        flush_summary(
                            &mut writer,
                            &mut bytes_written,
                            &worker_path,
                            &mut buckets,
                            last_summary.elapsed(),
                        );
                        let _ = writer.flush();
                        break;
                    }
                }

                if last_summary.elapsed() >= SUMMARY_INTERVAL {
                    flush_summary(
                        &mut writer,
                        &mut bytes_written,
                        &worker_path,
                        &mut buckets,
                        last_summary.elapsed(),
                    );
                    last_summary = Instant::now();
                    let _ = writer.flush();
                }
            }
        });

    let display_path = crate::diagnostics::shorten_path_for_debug(&path);
    tracing::info!(path = %display_path, "Performance telemetry enabled");
    true
}

/// Initialize the background perf logger early at startup if `perf-log` feature or `FJORD_PERF_LOG` is active.
pub fn init() {
    let Some(path) = resolve_configured_path() else {
        return;
    };
    if ensure_worker_started(path) {
        ENABLED.store(true, Ordering::Release);
        fjord_ssh::profiler::set_global_profiling_enabled(true);
    }
}

/// Enable or disable performance profiling live at runtime (used by Settings → Updates → Diagnostics).
pub fn set_enabled(enabled: bool) {
    let was_enabled = ENABLED.load(Ordering::Acquire);
    fjord_ssh::profiler::set_global_profiling_enabled(enabled);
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
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            let _ = fs::remove_file(&path);
        }
        let prev = path.with_extension("prev.jsonl");
        if fs::symlink_metadata(&prev).is_ok_and(|m| m.file_type().is_file()) {
            let _ = fs::remove_file(&prev);
        }
    }
}

/// Open Finder / Explorer / file manager pointing at `perf.jsonl` (or its parent directory).
pub fn reveal_log_in_file_manager() {
    let path = display_log_path();
    let parent = path.parent().map(Path::to_path_buf);
    if let Some(dir) = &parent
        && crate::diagnostics::ensure_private_dir(dir).is_err()
    {
        return;
    }

    #[cfg(target_os = "macos")]
    {
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            && let Ok(canon) = fs::canonicalize(&path)
        {
            let _ = std::process::Command::new("/usr/bin/open")
                .arg("-R")
                .arg("--")
                .arg(&canon)
                .spawn();
        } else if let Some(dir) = parent
            && let Ok(canon) = fs::canonicalize(&dir)
        {
            let _ = std::process::Command::new("/usr/bin/open")
                .arg("--")
                .arg(canon)
                .spawn();
        }
    }

    #[cfg(target_os = "windows")]
    {
        let explorer = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("explorer.exe");
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            && let Ok(canon) = fs::canonicalize(&path)
        {
            let s = canon.to_string_lossy();
            if s.contains(',') {
                if let Some(dir) = canon.parent() {
                    let _ = std::process::Command::new(&explorer).arg(dir).spawn();
                }
            } else {
                let _ = std::process::Command::new(&explorer)
                    .arg(format!("/select,{s}"))
                    .spawn();
            }
        } else if let Some(dir) = parent
            && let Ok(canon) = fs::canonicalize(&dir)
        {
            let _ = std::process::Command::new(&explorer).arg(canon).spawn();
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(dir) = parent
            && let Ok(canon) = fs::canonicalize(&dir)
        {
            let _ = std::process::Command::new("xdg-open").arg(canon).spawn();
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
    bytes_written: &mut u64,
    worker_path: &Path,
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
    })
    .to_string();
    write_perf_line(writer, bytes_written, worker_path, &line);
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

/// Build a Markdown performance report summarizing all recorded windows and slowest spikes
/// in `perf.jsonl` (and `perf.prev.jsonl` if present).
pub fn export_report_markdown(debug_header: &str) -> String {
    let path = display_log_path();
    let prev = path.with_extension("prev.jsonl");
    let mut combined = String::new();
    if let Ok(prev_bytes) = fjord_vault::read_bounded_regular_file(&prev, MAX_LOG_FILE_BYTES) {
        let prev_text = String::from_utf8_lossy(&prev_bytes);
        combined.push_str(&prev_text);
        if !combined.ends_with('\n') && !combined.is_empty() {
            combined.push('\n');
        }
    }
    if let Ok(cur_bytes) = fjord_vault::read_bounded_regular_file(&path, MAX_LOG_FILE_BYTES) {
        combined.push_str(&String::from_utf8_lossy(&cur_bytes));
    }
    summarize_perf_jsonl(&combined, debug_header)
}

#[derive(Default)]
struct ScopeAggregate {
    samples: u64,
    max_p50_us: u64,
    max_p95_us: u64,
    max_p99_us: u64,
    max_us: u64,
    total_ms: f64,
}

fn summarize_perf_jsonl(raw_jsonl: &str, debug_header: &str) -> String {
    let mut out = String::new();
    out.push_str("# Fjord Performance Report\n\n");
    if !debug_header.trim().is_empty() {
        out.push_str(debug_header.trim());
        out.push_str("\n\n");
    }

    let mut aggregates: BTreeMap<String, ScopeAggregate> = BTreeMap::new();
    let mut spikes: Vec<(u64, String, Option<String>)> = Vec::new();
    let mut summary_windows = 0u64;
    let mut dropped_total = 0u64;

    for line in raw_jsonl.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        match val.get("kind").and_then(|k| k.as_str()) {
            Some("summary") => {
                summary_windows += 1;
                dropped_total += val.get("dropped").and_then(|v| v.as_u64()).unwrap_or(0);
                if let Some(scopes) = val.get("scopes").and_then(|s| s.as_object()) {
                    for (name, stats) in scopes {
                        let agg = aggregates.entry(name.clone()).or_default();
                        agg.samples += stats.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
                        agg.max_p50_us = agg
                            .max_p50_us
                            .max(stats.get("p50_us").and_then(|v| v.as_u64()).unwrap_or(0));
                        agg.max_p95_us = agg
                            .max_p95_us
                            .max(stats.get("p95_us").and_then(|v| v.as_u64()).unwrap_or(0));
                        agg.max_p99_us = agg
                            .max_p99_us
                            .max(stats.get("p99_us").and_then(|v| v.as_u64()).unwrap_or(0));
                        agg.max_us = agg
                            .max_us
                            .max(stats.get("max_us").and_then(|v| v.as_u64()).unwrap_or(0));
                        agg.total_ms += stats
                            .get("total_ms")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0);
                    }
                }
            }
            Some("spike") => {
                let us = val.get("us").and_then(|v| v.as_u64()).unwrap_or(0);
                let scope = val
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let detail = val
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                spikes.push((us, scope, detail));
            }
            _ => {}
        }
    }

    if aggregates.is_empty() && spikes.is_empty() {
        out.push_str(
            "_No performance telemetry recorded yet. Enable **Performance profiler (`perf.jsonl`)** \
             in Settings → Updates → Diagnostics, reproduce the slowdown, and export again._\n",
        );
        return out;
    }

    out.push_str(&format!(
        "Recorded **{summary_windows}** summary windows, **{}** spikes, **{}** dropped samples.\n\n",
        spikes.len(),
        dropped_total
    ));

    if !aggregates.is_empty() {
        out.push_str("## Scope Summary\n\n");
        out.push_str("| Scope | Samples | Peak p50 | Peak p95 | Peak p99 | Max | Total |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for (scope, agg) in &aggregates {
            out.push_str(&format!(
                "| `{scope}` | {} | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms | {:.1} ms |\n",
                agg.samples,
                agg.max_p50_us as f64 / 1000.0,
                agg.max_p95_us as f64 / 1000.0,
                agg.max_p99_us as f64 / 1000.0,
                agg.max_us as f64 / 1000.0,
                agg.total_ms,
            ));
        }
        out.push('\n');
    }

    if !spikes.is_empty() {
        spikes.sort_by_key(|a| std::cmp::Reverse(a.0));
        out.push_str("## Slowest Spikes (top 25)\n\n");
        for (us, scope, detail) in spikes.into_iter().take(25) {
            let ms = us as f64 / 1000.0;
            match detail {
                Some(d) if !d.is_empty() => {
                    out.push_str(&format!("- **{ms:.2} ms** — `{scope}` ({d})\n"));
                }
                _ => {
                    out.push_str(&format!("- **{ms:.2} ms** — `{scope}`\n"));
                }
            }
        }
    }

    out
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

    #[test]
    fn summarizes_perf_jsonl_summaries_and_top_spikes() {
        let sample = r#"
{"ts_ms":1,"kind":"summary","window_s":5.0,"dropped":2,"scopes":{"terminal.paint":{"n":120,"p50_us":900,"p95_us":2400,"p99_us":4100,"max_us":9500,"total_ms":140.5}}}
{"ts_ms":2,"kind":"spike","scope":"terminal.paint","us":9500,"ms":9.5,"detail":"rows=40"}
{"ts_ms":3,"kind":"spike","scope":"sftp.list.paint","us":18200,"ms":18.2,"detail":"vis=32/5000"}
"#;
        let report = summarize_perf_jsonl(sample, "### Fjord Debug Info\n- **Version:** `0.4.0`");
        assert!(report.contains("# Fjord Performance Report"));
        assert!(report.contains("`terminal.paint`"));
        assert!(report.contains("120"));
        assert!(report.contains("**18.20 ms** — `sftp.list.paint`"));
        assert!(report.contains("**2** dropped samples"));

        let empty_report = summarize_perf_jsonl("", "");
        assert!(empty_report.contains("No performance telemetry recorded yet"));
    }
}
