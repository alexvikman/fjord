//! Cross-platform local PTY session powered by `portable-pty`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use parking_lot::Mutex;
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tracing::{debug, warn};

use crate::{SessionError, SessionExit, SessionSize, SessionTransport};

/// Configuration for spawning a local interactive shell inside a PTY.
#[derive(Debug, Clone)]
#[derive(Default)]
pub struct LocalPtyConfig {
    /// Explicit shell executable path. When `None`, the platform default shell is used.
    pub program: Option<String>,
    /// Arguments passed to the shell. When `None`, sensible interactive defaults are used.
    pub args: Option<Vec<String>>,
    /// Initial working directory. Defaults to the user's home directory.
    pub cwd: Option<PathBuf>,
    /// Extra environment variables to inject.
    pub env: Vec<(String, String)>,
    /// Initial PTY dimensions.
    pub size: SessionSize,
}


/// A running local PTY session.
pub struct LocalPtySession {
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    writer: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    closed: Arc<AtomicBool>,
    label: String,
    child_pid: Option<u32>,
}

impl LocalPtySession {
    /// Spawn a local PTY session and stream output bytes to `on_output` on a dedicated reader thread.
    pub fn spawn<F, E>(
        config: LocalPtyConfig,
        mut on_output: F,
        on_exit: E,
    ) -> Result<Arc<Self>, SessionError>
    where
        F: FnMut(&[u8]) + Send + 'static,
        E: FnOnce(SessionExit) + Send + 'static,
    {
        let pty_system = native_pty_system();
        let pty_size = PtySize {
            rows: config.size.rows.max(1),
            cols: config.size.cols.max(2),
            pixel_width: config.size.pixel_width,
            pixel_height: config.size.pixel_height,
        };

        let pair = pty_system
            .openpty(pty_size)
            .map_err(|err| SessionError::OpenPty(err.to_string()))?;

        let (program, default_args) = match config.program {
            Some(program) => (program, Vec::new()),
            None => default_shell(),
        };
        let args = config.args.unwrap_or(default_args);
        let label = shell_display_name(&program);

        let mut cmd = CommandBuilder::new(&program);
        for arg in &args {
            cmd.arg(arg);
        }

        if let Some(cwd) = config.cwd.or_else(default_home_dir) {
            cmd.cwd(cwd);
        }

        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "Fjord");
        cmd.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));

        #[cfg(target_os = "macos")]
        {
            if std::env::var_os("LANG").is_none() {
                cmd.env("LANG", "en_US.UTF-8");
            }
        }

        for (key, value) in &config.env {
            if key.is_empty()
                || key.contains('\0')
                || key.contains('=')
                || value.contains('\0')
            {
                continue;
            }
            cmd.env(key, value);
        }

        debug!(%program, ?args, "spawning local PTY shell");

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|source| SessionError::Spawn {
                program: program.clone(),
                source,
            })?;

        // Drop slave in parent so EOF is observed when the child exits.
        drop(pair.slave);

        let child_pid = child.process_id();
        let killer = child.clone_killer();
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|err| SessionError::OpenPty(err.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|err| SessionError::OpenPty(err.to_string()))?;

        let master = Arc::new(Mutex::new(Some(pair.master)));
        let writer = Arc::new(Mutex::new(Some(writer)));
        let closed = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = mpsc::channel::<Option<u32>>();

        let reader_closed = Arc::clone(&closed);
        thread::Builder::new()
            .name(format!("fjord-pty-reader-{label}"))
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => on_output(&buf[..n]),
                        Err(err) => {
                            if !reader_closed.load(Ordering::Relaxed) {
                                debug!("PTY reader ended with error: {err}");
                            }
                            break;
                        }
                    }
                }

                reader_closed.store(true, Ordering::SeqCst);
                let code = exit_rx
                    .recv_timeout(Duration::from_secs(2))
                    .ok()
                    .flatten();
                on_exit(SessionExit::from_code(code));
            })
            .map_err(|err| SessionError::OpenPty(err.to_string()))?;

        // Wait for the child process on a dedicated thread so that on Windows ConPTY
        // we can close the pseudo-console (`ClosePseudoConsole` via dropping `master`)
        // as soon as the child exits while the reader thread is still actively draining
        // the output pipe. Without this, ConPTY keeps the output pipe open indefinitely
        // after the shell exits and `reader.read()` never observes EOF.
        let waiter_closed = Arc::clone(&closed);
        let waiter_writer = Arc::clone(&writer);
        #[cfg(windows)]
        let waiter_master = Arc::clone(&master);
        thread::Builder::new()
            .name(format!("fjord-pty-wait-{label}"))
            .spawn(move || {
                let code = match child.wait() {
                    Ok(status) => Some(status.exit_code()),
                    Err(err) => {
                        warn!("failed to wait for PTY child: {err}");
                        None
                    }
                };
                let _ = exit_tx.send(code);
                waiter_closed.store(true, Ordering::SeqCst);
                let _ = waiter_writer.lock().take();
                #[cfg(windows)]
                {
                    let master_to_drop = waiter_master.lock().take();
                    drop(master_to_drop);
                }
            })
            .map_err(|err| SessionError::OpenPty(err.to_string()))?;

        Ok(Arc::new(Self {
            master,
            writer,
            killer: Mutex::new(killer),
            closed,
            label,
            child_pid,
        }))
    }
}

impl SessionTransport for LocalPtySession {
    fn write(&self, data: &[u8]) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let mut guard = self.writer.lock();
        let Some(writer) = guard.as_mut() else {
            return Err(SessionError::Closed);
        };
        writer.write_all(data)?;
        writer.flush()?;
        Ok(())
    }

    fn resize(&self, size: SessionSize) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        let pty_size = PtySize {
            rows: size.rows.max(1),
            cols: size.cols.max(2),
            pixel_width: size.pixel_width,
            pixel_height: size.pixel_height,
        };
        let guard = self.master.lock();
        let Some(master) = guard.as_ref() else {
            return Ok(());
        };
        master
            .resize(pty_size)
            .map_err(|err| SessionError::Resize(err.to_string()))
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            // Drop writer first to send EOF, then terminate the child process.
            let _ = self.writer.lock().take();
            if let Err(err) = self.killer.lock().kill() {
                debug!("PTY child kill returned: {err}");
            }
        }
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn working_dir(&self) -> Option<PathBuf> {
        if self.closed.load(Ordering::Relaxed) {
            return None;
        }
        let pid = self.child_pid?;
        query_process_cwd(pid)
    }

    fn foreground_process(&self) -> Option<String> {
        if self.closed.load(Ordering::Relaxed) {
            return None;
        }
        #[cfg(unix)]
        let pid = self
            .master
            .lock()
            .as_ref()
            .and_then(|m| m.process_group_leader())
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .or(self.child_pid)?;
        #[cfg(not(unix))]
        let pid = self.child_pid?;

        query_foreground_process(pid)
    }
}

/// Extract a concise, safe display label from a process command line (argv tokens).
///
/// Only the executable basename is kept, plus an optional alphanumeric subcommand for
/// well-known multi-command CLI tools (`cargo`, `docker`, `git`, `npm`, etc.) so flags,
/// paths, and potential credentials in arguments are never surfaced in the UI chrome.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub(crate) fn format_process_label(argv: &[&str]) -> Option<String> {
    let raw_cmd = argv.first()?.trim();
    if raw_cmd.is_empty() {
        return None;
    }
    let stripped_login = raw_cmd.trim_start_matches('-');
    let base = stripped_login
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(stripped_login);
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(base)
        .trim();
    if base.is_empty() {
        return None;
    }
    let base_clean: String = base
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    if base_clean.is_empty() {
        return None;
    }

    let lower = base_clean.to_ascii_lowercase();
    let allows_subcommand = matches!(
        lower.as_str(),
        "cargo" | "docker" | "podman" | "git" | "npm" | "pnpm" | "yarn" | "bun" | "kubectl" | "go" | "uv"
    );
    if allows_subcommand
        && let Some(sub) = argv.get(1).map(|s| s.trim())
        && !sub.is_empty()
        && !sub.starts_with('-')
        && sub.len() <= 24
        && sub
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Some(format!("{base_clean} {sub}"));
    }

    Some(base_clean)
}

#[cfg(target_os = "macos")]
fn query_foreground_process(pid: u32) -> Option<String> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    let parts: Vec<&str> = line.split_whitespace().take(3).collect();
    format_process_label(&parts)
}

#[cfg(target_os = "linux")]
fn query_foreground_process(pid: u32) -> Option<String> {
    if let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let tokens: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .take(3)
            .filter_map(|s| std::str::from_utf8(s).ok().map(ToString::to_string))
            .collect();
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        if let Some(label) = format_process_label(&refs) {
            return Some(label);
        }
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let trimmed = comm.trim();
    format_process_label(&[trimmed])
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn query_foreground_process(_pid: u32) -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn query_process_cwd(pid: u32) -> Option<PathBuf> {
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(["-a", "-d", "cwd", "-Fn", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix('n')
            && !path.is_empty()
        {
            let pb = PathBuf::from(path);
            if pb.is_dir() {
                return Some(pb);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn query_process_cwd(pid: u32) -> Option<PathBuf> {
    let pb = std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
    pb.is_dir().then_some(pb)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn query_process_cwd(_pid: u32) -> Option<PathBuf> {
    None
}

impl Drop for LocalPtySession {
    fn drop(&mut self) {
        self.close();
    }
}

fn shell_display_name(program: &str) -> String {
    std::path::Path::new(program)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("shell")
        .to_string()
}

fn default_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
}

#[cfg(unix)]
fn default_shell() -> (String, Vec<String>) {
    let program = std::env::var("SHELL")
        .ok()
        .filter(|s| {
            let t = s.trim();
            !t.is_empty() && !t.contains('\0') && std::path::Path::new(t).is_absolute()
        })
        .unwrap_or_else(|| {
            if std::path::Path::new("/bin/zsh").exists() {
                "/bin/zsh".to_string()
            } else if std::path::Path::new("/bin/bash").exists() {
                "/bin/bash".to_string()
            } else {
                "/bin/sh".to_string()
            }
        });

    // Launch as a login shell on macOS so PATH and user profiles initialize properly.
    let args = if cfg!(target_os = "macos")
        && (program.ends_with("zsh") || program.ends_with("bash") || program.ends_with("fish"))
    {
        vec!["-l".to_string()]
    } else {
        Vec::new()
    };

    (program, args)
}

/// Built-in PowerShell shell integration & breathable two-line prompt for Windows sessions.
///
/// Runs after the user's `$PROFILE` via `-NoExit -EncodedCommand`:
/// - Emits `OSC 9;9;<cwd>` and `OSC 133;D/A/B` so Fjord's pane headers, tabs, and prompt
///   navigation stay in sync on every `cd` and command completion.
/// - Preserves any custom prompt already configured in `$PROFILE` (e.g. Starship / Oh My Posh).
/// - Replaces only the stock verbose `PS C:\Users\...\...>` prompt with a clean two-line prompt
///   (`~` home shortening + deep-path truncation on line 1, full-width `> ` input on line 2).
#[cfg_attr(not(windows), allow(dead_code))]
const POWERSHELL_INTEGRATION_SCRIPT: &str = concat!(
    "$global:__fjord_orig=(Get-Command prompt -ErrorAction SilentlyContinue).ScriptBlock;",
    "$global:__fjord_custom=$global:__fjord_orig -and ($global:__fjord_orig.ToString() -notmatch 'PS \\$\\(\\$executionContext\\.SessionState\\.Path\\.CurrentLocation\\)');",
    "function global:prompt{",
    "$ok=$?;",
    "$code=if($ok){0}elseif($LASTEXITCODE -and $LASTEXITCODE -ne 0){$LASTEXITCODE}else{1};",
    "$e=[char]27;",
    "$loc=$executionContext.SessionState.Path.CurrentLocation;",
    "$p=$loc.ProviderPath;",
    "$osc=if($loc.Provider.Name -eq 'FileSystem'){\"${e}]9;9;${p}${e}\\\"}else{''};",
    "$mark=\"${e}]133;D;${code}${e}\\${osc}${e}]133;A${e}\\\";",
    "$end=\"${e}]133;B${e}\\\";",
    "if($global:__fjord_custom){return \"${mark}$(& $global:__fjord_orig)${end}\"}",
    "$short=$p;",
    "if($HOME){",
    "$h=$HOME.TrimEnd('\\','/');",
    "if($p.Equals($h,[System.StringComparison]::OrdinalIgnoreCase)){$short='~'}",
    "elseif($p.StartsWith($h+'\\',[System.StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($h+'/',[System.StringComparison]::OrdinalIgnoreCase)){$short='~'+$p.Substring($h.Length)}",
    "}",
    "$parts=$short -split '[\\\\/]';",
    "if($parts.Length -gt 3){$short=$parts[0]+'\\...\\'+$parts[$parts.Length-2]+'\\'+$parts[$parts.Length-1]}",
    "$ac=if($ok){'32'}else{'31'};",
    "return \"${mark}${e}[36m${short}${e}[0m`n${e}[${ac}m>${e}[0m ${end}\"",
    "}"
);

/// Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand` (immune to quoting quirks).
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_powershell_encoded_command(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(windows)]
fn default_shell() -> (String, Vec<String>) {
    // Prefer PowerShell 7 (`pwsh.exe`), falling back to Windows PowerShell, then `cmd.exe`.
    let encoded = encode_powershell_encoded_command(POWERSHELL_INTEGRATION_SCRIPT);
    let ps_args = vec![
        "-NoLogo".to_string(),
        "-NoExit".to_string(),
        "-EncodedCommand".to_string(),
        encoded,
    ];
    if let Some(pwsh) = find_in_path("pwsh.exe") {
        (pwsh, ps_args)
    } else if let Some(ps) = find_in_path("powershell.exe") {
        (ps, ps_args)
    } else {
        (
            std::env::var("COMSPEC")
                .ok()
                .filter(|p| std::path::Path::new(p).is_absolute())
                .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".to_string()),
            Vec::new(),
        )
    }
}

#[cfg(windows)]
fn find_in_path(binary: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        POWERSHELL_INTEGRATION_SCRIPT, encode_powershell_encoded_command, format_process_label,
    };

    #[test]
    fn encodes_powershell_utf16le_base64_and_integration_script() {
        // "hi" in UTF-16LE is [0x68, 0x00, 0x69, 0x00] -> Base64 "aABpAA=="
        assert_eq!(encode_powershell_encoded_command("hi"), "aABpAA==");
        assert!(POWERSHELL_INTEGRATION_SCRIPT.contains("]9;9;"));
        assert!(POWERSHELL_INTEGRATION_SCRIPT.contains("]133;A"));
        assert!(POWERSHELL_INTEGRATION_SCRIPT.contains("]133;B"));
        assert!(POWERSHELL_INTEGRATION_SCRIPT.contains("]133;D;"));
        assert!(!encode_powershell_encoded_command(POWERSHELL_INTEGRATION_SCRIPT).is_empty());
    }

    #[test]
    fn formats_shells_and_subcommands_safely() {
        assert_eq!(format_process_label(&["-zsh"]).as_deref(), Some("zsh"));
        assert_eq!(
            format_process_label(&["/opt/homebrew/bin/nvim", "src/main.rs"]).as_deref(),
            Some("nvim")
        );
        assert_eq!(
            format_process_label(&["cargo", "test", "--workspace"]).as_deref(),
            Some("cargo test")
        );
        assert_eq!(
            format_process_label(&["docker", "compose", "up", "--build"]).as_deref(),
            Some("docker compose")
        );
        // Flags and potentially sensitive arguments must never appear in the label.
        assert_eq!(
            format_process_label(&["curl", "-H", "Authorization: Bearer secret"]).as_deref(),
            Some("curl")
        );
        assert_eq!(
            format_process_label(&["cargo", "--version"]).as_deref(),
            Some("cargo")
        );
        assert_eq!(
            format_process_label(&[r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"])
                .as_deref(),
            Some("powershell")
        );
    }
}
