//! Privacy-first local diagnostics: rolling application log (`fjord.log`), local crash/panic
//! reports (`crash-*.log` with backtrace), system debug info formatting, and logs folder helpers.
//!
//! All diagnostic files stay strictly local on disk (`0o600` on Unix, never synced or uploaded)
//! and exclude vault contents, hostnames, usernames, and credentials.

use std::backtrace::Backtrace;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

const MAX_APP_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_CRASH_LOGS_KEPT: usize = 10;
const CRASH_LOG_TAIL_LINES: usize = 35;
const CRASH_LOG_TAIL_MAX_BYTES: usize = 8 * 1024;
const MAX_BREADCRUMBS: usize = 24;

static APP_LOG_WRITER: OnceLock<Arc<Mutex<RollingFileState>>> = OnceLock::new();
static PANIC_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static OS_VERSION_CACHE: OnceLock<String> = OnceLock::new();
static PROCESS_START: OnceLock<Instant> = OnceLock::new();
static BREADCRUMBS: OnceLock<Mutex<VecDeque<(u64, &'static str)>>> = OnceLock::new();

/// Platform-standard local directory for Fjord logs (`fjord.log`, `crash-*.log`, `perf.jsonl`).
pub fn logs_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home.join("Library/Logs/Fjord");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = dirs::data_local_dir() {
            return local.join("Fjord").join("Logs");
        }
    }
    if let Some(state) = dirs::state_dir().or_else(dirs::data_local_dir) {
        return state.join("fjord");
    }
    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("fjord-logs-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("fjord-logs")
    }
}

/// Active rolling application log path (`<logs_dir>/fjord.log`).
pub fn app_log_path() -> PathBuf {
    logs_dir().join("fjord.log")
}

/// Size in bytes of `fjord.log` if it exists.
pub fn app_log_size_bytes() -> Option<u64> {
    fs::metadata(app_log_path()).ok().map(|m| m.len())
}

/// Count how many local `crash-*.log` reports exist in `logs_dir()`.
pub fn crash_report_count() -> usize {
    list_crash_reports_in(&logs_dir()).len()
}

/// Open the Fjord logs directory in Finder / Explorer / file manager.
pub fn open_logs_dir_in_file_manager() {
    open_private_dir_in_file_manager(&logs_dir());
}

/// Open the Fjord SSH session logs directory (`<logs_dir>/sessions`) in Finder / Explorer.
pub fn open_session_logs_dir_in_file_manager() {
    open_private_dir_in_file_manager(&logs_dir().join("sessions"));
}

fn open_private_dir_in_file_manager(dir: &Path) {
    if ensure_private_dir(dir).is_err() {
        return;
    }
    let Ok(canonical) = fs::canonicalize(dir) else {
        return;
    };

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg("--")
            .arg(&canonical)
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let explorer = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("explorer.exe");
        let _ = std::process::Command::new(explorer).arg(&canonical).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg(&canonical)
            .spawn();
    }
}

pub(crate) fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing symlinked or non-directory logs path",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing symlinked or non-directory logs path",
            ));
        }
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing logs directory owned by another user",
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let post = fs::symlink_metadata(dir)?;
        if (post.mode() & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing logs directory with overly permissive permissions",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

pub(crate) fn open_private_append_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing symlinked or non-regular log file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing non-regular log file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing log file owned by another user",
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn open_private_new_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

struct RollingFileState {
    path: PathBuf,
    backup_path: PathBuf,
    max_bytes: u64,
    bytes_written: u64,
    file: Option<File>,
}

impl RollingFileState {
    fn new(path: PathBuf, max_bytes: u64) -> Self {
        let backup_path = rotated_log_path(&path);
        let mut state = Self {
            path,
            backup_path,
            max_bytes: max_bytes.max(1024),
            bytes_written: 0,
            file: None,
        };
        state.reopen();
        state
    }

    fn reopen(&mut self) {
        self.file = None;
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_file() {
                return;
            }
            if meta.len() >= self.max_bytes {
                let _ = fs::rename(&self.path, &self.backup_path);
            }
        }
        if let Ok(file) = open_private_append_file(&self.path) {
            self.bytes_written = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.file.is_none() {
            self.reopen();
        }
        if self.bytes_written.saturating_add(buf.len() as u64) > self.max_bytes {
            if let Some(mut old) = self.file.take() {
                let _ = old.flush();
            }
            let _ = fs::rename(&self.path, &self.backup_path);
            self.reopen();
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(buf.len());
        };
        let written = file.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

fn rotated_log_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("fjord.log"));
    name.push(".1");
    path.with_file_name(name)
}

#[derive(Clone)]
struct RollingMakeWriter {
    state: Arc<Mutex<RollingFileState>>,
}

struct RollingGuard {
    state: Arc<Mutex<RollingFileState>>,
}

impl Write for RollingGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.flush()
    }
}

impl<'a> MakeWriter<'a> for RollingMakeWriter {
    type Writer = RollingGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RollingGuard {
            state: Arc::clone(&self.state),
        }
    }
}

/// Initialize global `tracing` logging to both stderr and `<logs_dir>/fjord.log` (size-capped
/// rolling log with `0o600` permissions on Unix).
pub fn init_logging() {
    let _ = PROCESS_START.set(Instant::now());
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let state = Arc::new(Mutex::new(RollingFileState::new(
        app_log_path(),
        MAX_APP_LOG_BYTES,
    )));
    let _ = APP_LOG_WRITER.set(Arc::clone(&state));
    let file_writer = RollingMakeWriter { state };

    let stderr_layer = tracing_subscriber::fmt::layer().with_writer(io::stderr);
    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(file_writer);

    let _ = tracing_subscriber::registry()
        .with(env_filter)
        .with(stderr_layer)
        .with(file_layer)
        .try_init();

    record_breadcrumb("app:startup");
    tracing::info!(
        version = %crate::updater::current_version_label(),
        os = %os_version_summary(),
        arch = std::env::consts::ARCH,
        pid = std::process::id(),
        "Starting Fjord"
    );
}

/// Record a privacy-safe UI/lifecycle breadcrumb in the in-memory ring buffer included in local
/// crash reports. Accepts `&'static str` only so dynamic hostnames, usernames, paths, or secrets
/// can never enter crash diagnostics.
pub fn record_breadcrumb(event: &'static str) {
    let ring = BREADCRUMBS.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_BREADCRUMBS)));
    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_BREADCRUMBS {
        guard.pop_front();
    }
    guard.push_back((now_unix_secs(), event));
}

fn snapshot_breadcrumbs() -> Vec<String> {
    let Some(ring) = BREADCRUMBS.get() else {
        return Vec::new();
    };
    let guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .map(|(secs, event)| {
            let (_, iso) = utc_timestamp_strings(*secs);
            format!("{iso}  {event}")
        })
        .collect()
}

fn format_uptime(elapsed: Duration) -> String {
    let total = elapsed.as_secs();
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Flush any buffered application log writes to disk.
pub fn flush_app_log() {
    if let Some(state) = APP_LOG_WRITER.get() {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.flush();
    }
}

/// Install a local crash/panic hook that writes `<logs_dir>/crash-<utc>-<pid>.log` with a
/// forced backtrace and recent `fjord.log` tail, then delegates to the previous hook.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if PANIC_IN_PROGRESS
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            crate::perf::flush();
            flush_app_log();
            if let Some(path) = write_crash_report_for_panic(info, &logs_dir()) {
                let _ = writeln!(
                    io::stderr(),
                    "Fjord crashed — local crash report written to {}",
                    path.display()
                );
            }
            PANIC_IN_PROGRESS.store(false, Ordering::Release);
        }
        previous(info);
    }));
}

fn write_crash_report_for_panic(
    info: &std::panic::PanicHookInfo<'_>,
    dir: &Path,
) -> Option<PathBuf> {
    let message = panic_payload_message(info);
    let location = info
        .location()
        .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
        .unwrap_or_else(|| "unknown".to_string());
    let thread_name = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    let backtrace = Backtrace::force_capture().to_string();
    let breadcrumbs = snapshot_breadcrumbs();
    let uptime = PROCESS_START
        .get()
        .map(|t0| format_uptime(t0.elapsed()))
        .unwrap_or_else(|| "unknown".to_string());
    let recent_logs = read_recent_log_tail(&dir.join("fjord.log"), CRASH_LOG_TAIL_LINES, CRASH_LOG_TAIL_MAX_BYTES);

    write_crash_report_to_dir(
        dir,
        &thread_name,
        &uptime,
        &location,
        &message,
        &backtrace,
        &breadcrumbs,
        &recent_logs,
    )
    .ok()
}

fn panic_payload_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn write_crash_report_to_dir(
    dir: &Path,
    thread_name: &str,
    uptime: &str,
    location: &str,
    message: &str,
    backtrace: &str,
    breadcrumbs: &[String],
    recent_logs: &[String],
) -> io::Result<PathBuf> {
    ensure_private_dir(dir)?;
    let (stamp_file, stamp_iso) = utc_timestamp_strings(now_unix_secs());
    let pid = std::process::id();
    let version = crate::updater::current_version_label();
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let os_label = os_version_summary();
    let arch = std::env::consts::ARCH;
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut chosen_path = None;
    let mut file = None;
    for suffix in 0..100u32 {
        let name = if suffix == 0 {
            format!("crash-{stamp_file}-{pid}.log")
        } else {
            format!("crash-{stamp_file}-{pid}-{suffix}.log")
        };
        let candidate = dir.join(name);
        match open_private_new_file(&candidate) {
            Ok(f) => {
                chosen_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let (path, mut file) = match (chosen_path, file) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Could not allocate unique crash log filename",
            ));
        }
    };

    writeln!(file, "=== Fjord Crash Report ===")?;
    writeln!(file, "Timestamp: {stamp_iso}")?;
    writeln!(file, "Version:   {version} ({profile})")?;
    writeln!(file, "OS:        {os_label} ({arch}, {cpus} CPUs)")?;
    writeln!(file, "PID:       {pid}")?;
    writeln!(file, "Uptime:    {uptime}")?;
    writeln!(file, "Thread:    {thread_name}")?;
    writeln!(file, "Location:  {location}")?;
    writeln!(file, "Message:   {message}")?;
    writeln!(file)?;
    writeln!(file, "=== Backtrace ===")?;
    writeln!(file, "{backtrace}")?;
    if !breadcrumbs.is_empty() {
        writeln!(file)?;
        writeln!(
            file,
            "=== Recent Breadcrumbs (last {} events) ===",
            breadcrumbs.len()
        )?;
        for entry in breadcrumbs {
            writeln!(file, "{entry}")?;
        }
    }
    if !recent_logs.is_empty() {
        writeln!(file)?;
        writeln!(file, "=== Recent Application Log (last {} lines) ===", recent_logs.len())?;
        for line in recent_logs {
            writeln!(file, "{line}")?;
        }
    }
    file.flush()?;
    drop(file);

    prune_old_crash_reports(dir, MAX_CRASH_LOGS_KEPT);
    Ok(path)
}

fn list_crash_reports_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut reports: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crash-") && n.ends_with(".log"))
        })
        .collect();
    // Lexicographical sort matches UTC timestamp order `crash-YYYYMMDD-HHMMSS-...log`.
    reports.sort();
    reports
}

fn prune_old_crash_reports(dir: &Path, keep_newest: usize) {
    let reports = list_crash_reports_in(dir);
    if reports.len() <= keep_newest {
        return;
    }
    let remove_count = reports.len() - keep_newest;
    for old in &reports[..remove_count] {
        let _ = fs::remove_file(old);
    }
}

fn read_recent_log_tail(path: &Path, max_lines: usize, max_bytes: usize) -> Vec<String> {
    const MAX_TAIL_READ_BYTES: u64 = 64 * 1024;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let Ok(mut file) = opts.open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let len = meta.len();
    let skip_partial_first = len > MAX_TAIL_READ_BYTES;
    if skip_partial_first && file.seek(SeekFrom::Start(len - MAX_TAIL_READ_BYTES)).is_err() {
        return Vec::new();
    }
    let reader = BufReader::new(file.take(MAX_TAIL_READ_BYTES));
    let mut ring: VecDeque<String> = VecDeque::with_capacity(max_lines + 1);
    let mut total_bytes = 0usize;
    let mut lines = reader.lines().map_while(Result::ok);
    if skip_partial_first {
        // Drop the potentially mid-line fragment when seeking from the middle of the file.
        let _ = lines.next();
    }
    for line in lines {
        let trimmed = if line.len() > 512 {
            let mut cut = 512;
            while cut > 0 && !line.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}…", &line[..cut])
        } else {
            line
        };
        total_bytes += trimmed.len();
        ring.push_back(trimmed);
        while ring.len() > max_lines || (total_bytes > max_bytes && ring.len() > 1) {
            if let Some(evicted) = ring.pop_front() {
                total_bytes = total_bytes.saturating_sub(evicted.len());
            }
        }
    }
    ring.into_iter().collect()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a Unix timestamp into `(filename_utc, iso_utc)` such as
/// `("20261225-194210", "2026-12-25T19:42:10Z")`.
pub fn utc_timestamp_strings(secs: u64) -> (String, String) {
    let (y, m, d, h, min) = crate::native_menu::utc_calendar_parts(secs);
    let sec = (secs % 60) as u32;
    (
        format!("{y:04}{m:02}{d:02}-{h:02}{min:02}{sec:02}"),
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}Z"),
    )
}

/// Detect a concise, human-readable OS + version string (cached for the process lifetime).
pub fn os_version_summary() -> &'static str {
    OS_VERSION_CACHE.get_or_init(detect_os_version).as_str()
}

fn detect_os_version() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                return format!("macOS {ver}");
            }
        }
        "macOS".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = fs::read_to_string("/etc/os-release") {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    let clean = rest.trim().trim_matches('"').trim();
                    if !clean.is_empty() {
                        return clean.to_string();
                    }
                }
            }
        }
        "Linux".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_LOCAL_MACHINE;

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
            let display_version = key
                .get_value::<String, _>("DisplayVersion")
                .or_else(|_| key.get_value::<String, _>("ReleaseId"))
                .ok();
            let build_number = key
                .get_value::<String, _>("CurrentBuildNumber")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            let ubr = key.get_value::<u32, _>("UBR").ok();
            return format_windows_version(display_version.as_deref(), build_number, ubr);
        }
        "Windows".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        std::env::consts::OS.to_string()
    }
}

#[cfg(any(target_os = "windows", test))]
fn format_windows_version(
    display_version: Option<&str>,
    build_number: Option<u32>,
    ubr: Option<u32>,
) -> String {
    let mut out = match build_number {
        Some(build) if build >= 22000 => "Windows 11".to_string(),
        Some(_) => "Windows 10".to_string(),
        None => "Windows".to_string(),
    };
    if let Some(dv) = display_version.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(' ');
        out.push_str(dv);
    }
    if let Some(build) = build_number {
        match ubr {
            Some(rev) => out.push_str(&format!(" (Build {build}.{rev})")),
            None => out.push_str(&format!(" (Build {build})")),
        }
    }
    out
}

/// Privacy-safe runtime snapshot used to render the Markdown Debug Info report.
#[derive(Debug, Clone)]
pub struct DebugInfoSnapshot {
    pub version: String,
    pub build_profile: &'static str,
    pub os_summary: String,
    pub arch: &'static str,
    pub cpu_count: usize,
    pub viewport_width_px: u32,
    pub viewport_height_px: u32,
    pub scale_factor: f32,
    pub ui_theme: String,
    pub color_scheme: String,
    pub font_family: String,
    pub font_size: f32,
    pub line_height: f32,
    pub total_tabs: usize,
    pub total_panes: usize,
    pub ssh_panes: usize,
    pub sftp_tabs: usize,
    pub vault_unlocked: bool,
    pub perf_enabled: bool,
    pub perf_log_bytes: u64,
    pub app_log_bytes: u64,
    pub crash_reports: usize,
    pub logs_dir_display: String,
}

/// Format a privacy-safe Markdown diagnostics block suitable for pasting into bug reports.
pub fn format_debug_info_markdown(info: &DebugInfoSnapshot) -> String {
    let vault_state = if info.vault_unlocked {
        "unlocked"
    } else {
        "locked"
    };
    let perf_state = if info.perf_enabled { "on" } else { "off" };
    let app_log_sz = fjord_ssh::sftp::format_bytes(info.app_log_bytes);
    let perf_log_sz = fjord_ssh::sftp::format_bytes(info.perf_log_bytes);
    format!(
        "### Fjord Debug Info\n\
         - **Version:** `{}` ({})\n\
         - **OS:** {} (`{}`, {} logical CPUs)\n\
         - **Display:** {}x{} @ {:.2}x scale\n\
         - **Theme / Scheme:** {} / {}\n\
         - **Font:** {} {:.1}pt (line height {:.2})\n\
         - **Workspace:** {} tabs, {} panes ({} SSH, {} SFTP) · Vault: {}\n\
         - **Profiler:** {} (`perf.jsonl`: {})\n\
         - **Logs:** `{}` (`fjord.log`: {}, crash reports: {})\n",
        info.version,
        info.build_profile,
        info.os_summary,
        info.arch,
        info.cpu_count,
        info.viewport_width_px,
        info.viewport_height_px,
        info.scale_factor,
        info.ui_theme,
        info.color_scheme,
        info.font_family,
        info.font_size,
        info.line_height,
        info.total_tabs,
        info.total_panes,
        info.ssh_panes,
        info.sftp_tabs,
        vault_state,
        perf_state,
        perf_log_sz,
        info.logs_dir_display,
        app_log_sz,
        info.crash_reports,
    )
}

/// Shorten the current user's home directory prefix to `~` so debug info never leaks usernames.
pub fn shorten_path_for_debug(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(home) = dirs::home_dir() {
        let home_str = home.display().to_string();
        let trimmed = home_str.trim_end_matches(['/', '\\']);
        if !trimmed.is_empty() && raw.starts_with(trimmed) {
            let rest = &raw[trimmed.len()..];
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') {
                return format!("~{rest}");
            }
        }
    }
    raw
}

/// Write a private report file (`0o600` on Unix, refusing symlinks) to `dest_path`.
pub fn write_private_report_file(dest_path: &Path, contents: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && meta.file_type().is_symlink()
    {
        return Err("Refusing to write report over a symlink".to_string());
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(dest_path)
        .map_err(|e| format!("Could not open {}: {e}", dest_path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("Could not inspect {}: {e}", dest_path.display()))?
        .file_type()
        .is_file()
    {
        return Err("Refusing non-regular export target".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Could not secure report permissions: {e}"))?;
    }
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("Could not write report: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Could not sync report: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn rolling_file_rotates_when_exceeding_max_bytes() {
        let dir = std::env::temp_dir().join(format!("fjord-diag-roll-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("fjord.log");
        let backup_path = dir.join("fjord.log.1");

        let mut writer = RollingFileState::new(log_path.clone(), 1024);
        let chunk = vec![b'a'; 600];
        writer.write_bytes(&chunk).unwrap();
        assert!(!backup_path.exists());
        writer.write_bytes(&chunk).unwrap();
        writer.flush().unwrap();

        assert!(backup_path.exists());
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 600);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_report_writes_sections_and_prunes_oldest_reports() {
        let dir = std::env::temp_dir().join(format!("fjord-diag-crash-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let recent = vec![
            "2026-12-25 INFO starting session".to_string(),
            "2026-12-25 WARN slow frame".to_string(),
        ];
        let crumbs = vec![
            "2026-12-25T12:00:00Z  app:startup".to_string(),
            "2026-12-25T12:00:05Z  tab:open_sftp".to_string(),
        ];
        let written = write_crash_report_to_dir(
            &dir,
            "main",
            "1m 05s",
            "src/test.rs:42:5",
            "index out of bounds",
            "0: test_frame\n1: main",
            &crumbs,
            &recent,
        )
        .expect("crash report written");
        let text = fs::read_to_string(&written).unwrap();
        assert!(text.contains("=== Fjord Crash Report ==="));
        assert!(text.contains("Uptime:    1m 05s"));
        assert!(text.contains("Location:  src/test.rs:42:5"));
        assert!(text.contains("Message:   index out of bounds"));
        assert!(text.contains("=== Backtrace ==="));
        assert!(text.contains("0: test_frame"));
        assert!(text.contains("=== Recent Breadcrumbs (last 2 events) ==="));
        assert!(text.contains("tab:open_sftp"));
        assert!(text.contains("slow frame"));

        // Seed 12 older crash files and verify pruning keeps exactly MAX_CRASH_LOGS_KEPT.
        for i in 0..12u32 {
            let p = dir.join(format!("crash-20250101-0000{i:02}-1.log"));
            fs::write(&p, b"old").unwrap();
        }
        prune_old_crash_reports(&dir, MAX_CRASH_LOGS_KEPT);
        let remaining = list_crash_reports_in(&dir);
        assert_eq!(remaining.len(), MAX_CRASH_LOGS_KEPT);
        assert!(remaining.contains(&written));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_privacy_safe_debug_info_markdown() {
        let snap = DebugInfoSnapshot {
            version: "0.4.0".to_string(),
            build_profile: "release",
            os_summary: "macOS 15.3".to_string(),
            arch: "aarch64",
            cpu_count: 12,
            viewport_width_px: 1512,
            viewport_height_px: 982,
            scale_factor: 2.0,
            ui_theme: "Slate".to_string(),
            color_scheme: "Catppuccin Mocha".to_string(),
            font_family: "JetBrains Mono".to_string(),
            font_size: 12.5,
            line_height: 1.2,
            total_tabs: 3,
            total_panes: 4,
            ssh_panes: 1,
            sftp_tabs: 1,
            vault_unlocked: false,
            perf_enabled: true,
            perf_log_bytes: 2048,
            app_log_bytes: 4096,
            crash_reports: 2,
            logs_dir_display: "~/Library/Logs/Fjord".to_string(),
        };
        let md = format_debug_info_markdown(&snap);
        assert!(md.contains("### Fjord Debug Info"));
        assert!(md.contains("`0.4.0` (release)"));
        assert!(md.contains("macOS 15.3 (`aarch64`, 12 logical CPUs)"));
        assert!(md.contains("1512x982 @ 2.00x scale"));
        assert!(md.contains("Vault: locked"));
        assert!(md.contains("crash reports: 2"));
    }

    #[test]
    fn utc_timestamp_strings_formats_cleanly() {
        let (file_ts, iso_ts) = utc_timestamp_strings(1_766_318_405);
        assert_eq!(file_ts, "20251221-120005");
        assert_eq!(iso_ts, "2025-12-21T12:00:05Z");
    }

    #[test]
    fn breadcrumbs_enforce_ring_limit_and_format_with_utc_timestamps() {
        for _ in 0..(MAX_BREADCRUMBS + 5) {
            record_breadcrumb("test:flood");
        }
        record_breadcrumb("test:latest");
        let snap = snapshot_breadcrumbs();
        assert_eq!(snap.len(), MAX_BREADCRUMBS);
        assert!(snap.last().is_some_and(|s| s.ends_with("  test:latest")));
    }

    #[test]
    fn uptime_and_windows_version_formatters_cover_common_cases() {
        assert_eq!(format_uptime(Duration::from_secs(7)), "7s");
        assert_eq!(format_uptime(Duration::from_secs(137)), "2m 17s");
        assert_eq!(format_uptime(Duration::from_secs(3665)), "1h 01m 05s");

        assert_eq!(
            format_windows_version(Some("24H2"), Some(26100), Some(2605)),
            "Windows 11 24H2 (Build 26100.2605)"
        );
        assert_eq!(
            format_windows_version(Some("22H2"), Some(19045), None),
            "Windows 10 22H2 (Build 19045)"
        );
        assert_eq!(format_windows_version(None, None, None), "Windows");
    }
}
