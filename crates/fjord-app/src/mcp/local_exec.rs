//! Scrubbed local subprocess execution and file I/O for explicitly shared local terminal panes.
//!
//! Security properties:
//! - Commands never inject keystrokes into an active local PTY; they run as isolated child
//!   processes in their own process group (on Unix) rooted at the shared pane's working directory.
//! - Timeouts and revocations kill the entire process group (`killpg(SIGKILL)`) and bound pipe
//!   drain waits so orphaned grandchildren can never hang the MCP worker thread indefinitely.
//! - Sensitive agent/cloud/API token environment variables are scrubbed before spawning.
//! - Privileged file writes pass paths strictly as positional `argv` parameters, refuse symlinks
//!   as `root`, write atomically in the destination directory (`0600` for new files), probe
//!   `sudo -n true` first so `NOPASSWD` hosts never receive a password on stdin, and otherwise use
//!   a single `sudo -k -S -p '' --` invocation (compatible with `sudo-rs` and `tty_tickets`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use fjord_ssh::ssh::prepare_sudo_noninteractive_command;
use fjord_ssh::ssh::{prepare_sudo_stdin_command, redact_secret_from_output};
use fjord_ssh::{ExecOptions, ExecOutput, SessionFileContent};
use zeroize::Zeroizing;

#[cfg(unix)]
use super::policy::SUDO_ATOMIC_INSTALL_SCRIPT;
use super::policy::{LocalProtectedPaths, resolve_local_path};

const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Result of attempting to read an existing local file (distinguishing NotFound vs other errors).
#[derive(Debug)]
pub enum LocalFileReadOutcome {
    Found(SessionFileContent),
    NotFound,
    Error(String),
}

#[cfg(unix)]
fn probe_local_sudo_nopasswd() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Execute an approved command locally in `cwd` as an isolated child process.
pub fn exec_local_command(
    command: &str,
    cwd: Option<&Path>,
    #[cfg_attr(not(unix), allow(unused_mut))] mut opts: ExecOptions,
    cancel: Arc<AtomicBool>,
) -> Result<ExecOutput, String> {
    if command.contains('\0') {
        return Err("Command must not contain NUL bytes".to_string());
    }
    let effective_cmd = if opts.sudo_password.is_some() {
        #[cfg(unix)]
        {
            let is_leading_sudo = command
                .trim_start()
                .strip_prefix("sudo")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
            if is_leading_sudo && probe_local_sudo_nopasswd() {
                opts.sudo_password = None;
                prepare_sudo_noninteractive_command(command)
            } else {
                prepare_sudo_stdin_command(command)
            }
        }
        #[cfg(not(unix))]
        {
            prepare_sudo_stdin_command(command)
        }
    } else {
        command.to_string()
    };
    let cmd = build_local_shell_command(&effective_cmd);
    run_local_command_inner(cmd, cwd, opts, cancel)
}

fn run_local_command_inner(
    mut cmd: Command,
    cwd: Option<&Path>,
    opts: ExecOptions,
    cancel: Arc<AtomicBool>,
) -> Result<ExecOutput, String> {
    if cancel.load(Ordering::Relaxed) {
        return Ok(ExecOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: None,
            signal: None,
            truncated: false,
            timed_out: false,
            cancelled: true,
        });
    }

    let timeout = opts
        .timeout
        .clamp(Duration::from_secs(1), Duration::from_secs(300));
    let max_stdout = opts.max_stdout_bytes.clamp(1024, 512 * 1024);
    let max_stderr = opts.max_stderr_bytes.clamp(1024, 256 * 1024);

    if let Some(dir) = cwd
        && dir.is_dir()
    {
        cmd.current_dir(dir);
    }

    // Scrub sensitive agent/IPC/cloud/registry token environment variables from local MCP subshells.
    for var in [
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "GPG_AGENT_INFO",
        "FJORD_IPC_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AZURE_CLIENT_SECRET",
        "KUBECONFIG",
        "DOCKER_AUTH_CONFIG",
        "DOCKER_CONFIG",
        "VAULT_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "STRIPE_API_KEY",
        "SLACK_TOKEN",
    ] {
        cmd.env_remove(var);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    cmd.stdin(if opts.sudo_password.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("Failed to spawn local command: {err}"))?;

    if let Some(ref pwd) = opts.sudo_password
        && let Some(mut stdin) = child.stdin.take()
    {
        let mut payload = Zeroizing::new(Vec::with_capacity(pwd.len() + 1));
        payload.extend_from_slice(pwd.as_bytes());
        payload.push(b'\n');
        let _ = stdin.write_all(&payload);
        let _ = stdin.flush();
        drop(stdin);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = out_tx.send(read_bounded_pipe(stdout_pipe, max_stdout));
    });
    std::thread::spawn(move || {
        let _ = err_tx.send(read_bounded_pipe(stderr_pipe, max_stderr));
    });

    let started = Instant::now();
    let mut timed_out = false;
    let mut cancelled = false;
    let exit_status = loop {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            kill_child_tree(&mut child);
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    kill_child_tree(&mut child);
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };

    let drain_wait = if timed_out || cancelled {
        PIPE_DRAIN_GRACE
    } else {
        Duration::from_secs(2)
    };
    let (stdout_bytes, stdout_trunc) = out_rx.recv_timeout(drain_wait).unwrap_or_default();
    let (stderr_bytes, stderr_trunc) = err_rx.recv_timeout(drain_wait).unwrap_or_default();

    let exit_code = exit_status
        .and_then(|s| s.code())
        .and_then(|c| u32::try_from(c).ok());

    let stdout = redact_secret_from_output(
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        opts.sudo_password.as_ref(),
    );
    let stderr = redact_secret_from_output(
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
        opts.sudo_password.as_ref(),
    );

    Ok(ExecOutput {
        stdout,
        stderr,
        exit_code,
        signal: None,
        truncated: stdout_trunc || stderr_trunc,
        timed_out,
        cancelled,
    })
}

fn kill_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if let Ok(pgid) = i32::try_from(child.id())
            && pgid > 0
        {
            #[allow(unsafe_code)]
            // SAFETY: `killpg` sends `SIGKILL` to the dedicated process group we created with
            // `process_group(0)` for this child.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

fn build_local_shell_command(command: &str) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(command);
        cmd
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", command]);
        cmd
    }
}

fn read_bounded_pipe(pipe: Option<impl Read>, max_bytes: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let avail = max_bytes.saturating_sub(out.len());
                if avail > 0 {
                    let take = avail.min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Read up to `max_bytes` from a local file, enforcing Fjord protected-path denial and
/// distinguishing `NotFound` from permission/I/O errors.
pub fn read_local_file_detailed(
    raw_path: &str,
    cwd: Option<&Path>,
    max_bytes: usize,
    protected: &LocalProtectedPaths,
) -> LocalFileReadOutcome {
    let resolved = match resolve_local_path(raw_path, cwd) {
        Ok(p) => p,
        Err(err) => return LocalFileReadOutcome::Error(err),
    };
    if let Some(reason) = protected.check_denied(&resolved) {
        return LocalFileReadOutcome::Error(reason);
    }
    let meta = match std::fs::metadata(&resolved) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return LocalFileReadOutcome::NotFound;
        }
        Err(err) => {
            return LocalFileReadOutcome::Error(format!(
                "Failed to inspect `{}`: {err}",
                resolved.display()
            ));
        }
    };
    if meta.is_dir() {
        return LocalFileReadOutcome::Error(format!("Path `{}` is a directory", resolved.display()));
    }
    let total_size = Some(meta.len());
    let cap = max_bytes.clamp(1, 512 * 1024);

    let mut file = match std::fs::File::open(&resolved) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return LocalFileReadOutcome::NotFound;
        }
        Err(err) => {
            return LocalFileReadOutcome::Error(format!(
                "Failed to open `{}`: {err}",
                resolved.display()
            ));
        }
    };
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    while out.len() < cap {
        let want = (cap - out.len()).min(buf.len());
        match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(err) => {
                return LocalFileReadOutcome::Error(format!(
                    "Failed to read `{}`: {err}",
                    resolved.display()
                ));
            }
        }
    }
    if total_size.is_some_and(|sz| (out.len() as u64) < sz) {
        truncated = true;
    }
    LocalFileReadOutcome::Found(SessionFileContent {
        bytes: out,
        truncated,
        total_size,
    })
}

/// Convenience wrapper for `read_file` tool calls.
pub fn read_local_file(
    raw_path: &str,
    cwd: Option<&Path>,
    max_bytes: usize,
    protected: &LocalProtectedPaths,
) -> Result<SessionFileContent, String> {
    match read_local_file_detailed(raw_path, cwd, max_bytes, protected) {
        LocalFileReadOutcome::Found(fc) => Ok(fc),
        LocalFileReadOutcome::NotFound => Err(format!("File `{raw_path}` not found")),
        LocalFileReadOutcome::Error(err) => Err(err),
    }
}

/// Atomically write a local file after explicit user diff approval (optionally via `sudo`).
///
/// Privileged writes refuse symlink targets (both pre-check and inside `root`), pass all paths
/// strictly as positional `argv` parameters, probe `sudo -n true` first (skipping stdin on
/// `NOPASSWD` hosts) or authenticate via a single `sudo -k -S -p '' --` invocation, and atomically
/// swap a `0600`-born temp file in the destination directory via `mv -f`.
pub fn write_local_file(
    raw_path: &str,
    cwd: Option<&Path>,
    content: &[u8],
    use_sudo: bool,
    sudo_password: Option<Zeroizing<String>>,
    protected: &LocalProtectedPaths,
    cancel: Arc<AtomicBool>,
) -> Result<PathBuf, String> {
    if content.len() > 2 * 1024 * 1024 {
        return Err("Refusing file write exceeding 2 MiB".to_string());
    }
    let resolved = resolve_local_path(raw_path, cwd)?;
    if let Some(reason) = protected.check_denied(&resolved) {
        return Err(reason);
    }

    if use_sudo {
        #[cfg(not(unix))]
        {
            let _ = (sudo_password, cancel);
            return Err("Privileged `use_sudo` local writes are only supported on Unix".to_string());
        }
        #[cfg(unix)]
        {
            if std::fs::symlink_metadata(&resolved)
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(format!(
                    "Refusing privileged write to symlink target `{}`",
                    resolved.display()
                ));
            }
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let tmp_path = std::env::temp_dir().join(format!(".fjord-mcp-edit-{suffix}"));
            write_private_temp_file(&tmp_path, content)?;

            let (cmd, effective_sudo_pwd) = if sudo_password.is_some() && !probe_local_sudo_nopasswd()
            {
                let mut c = Command::new("sudo");
                c.args([
                    "-k",
                    "-S",
                    "-p",
                    "",
                    "--",
                    "/bin/sh",
                    "-c",
                    SUDO_ATOMIC_INSTALL_SCRIPT,
                    "_",
                ])
                .arg(&tmp_path)
                .arg(&resolved)
                .arg(&suffix);
                (c, sudo_password)
            } else {
                let mut c = Command::new("sudo");
                c.args(["-n", "--", "/bin/sh", "-c", SUDO_ATOMIC_INSTALL_SCRIPT, "_"])
                    .arg(&tmp_path)
                    .arg(&resolved)
                    .arg(&suffix);
                (c, None)
            };

            let res = run_local_command_inner(
                cmd,
                cwd,
                ExecOptions {
                    timeout: Duration::from_secs(30),
                    sudo_password: effective_sudo_pwd,
                    ..ExecOptions::default()
                },
                cancel,
            );
            let _ = std::fs::remove_file(&tmp_path);
            let out = res?;
            if out.exit_code != Some(0) {
                return Err(format!(
                    "Privileged write failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            return Ok(resolved);
        }
    }

    let parent = resolved
        .parent()
        .ok_or_else(|| "Target path has no parent directory".to_string())?;
    let tmp_path = parent.join(format!(".fjord-mcp-tmp-{}", uuid::Uuid::new_v4().simple()));
    write_private_temp_file(&tmp_path, content)?;
    if let Ok(existing_meta) = std::fs::metadata(&resolved) {
        let _ = std::fs::set_permissions(&tmp_path, existing_meta.permissions());
    }
    if let Err(err) = std::fs::rename(&tmp_path, &resolved) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to replace `{}`: {err}", resolved.display()));
    }
    Ok(resolved)
}

fn write_private_temp_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|err| format!("Failed to create temp file: {err}"))?;
    f.write_all(content)
        .map_err(|err| format!("Failed to write temp file: {err}"))?;
    let _ = f.sync_all();
    Ok(())
}

/// POSIX single-quote escaping (`'` -> `'\''`).
pub fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_entire_process_group_without_hanging() {
        #[cfg(unix)]
        {
            let started = Instant::now();
            let out = exec_local_command(
                "sleep 30 | cat",
                None,
                ExecOptions {
                    timeout: Duration::from_secs(1),
                    ..ExecOptions::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            assert!(out.timed_out);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "timed out command hung for {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn redacts_sudo_password_if_echoed_to_stdout() {
        let out = exec_local_command(
            "echo secret-pass-123",
            None,
            ExecOptions {
                sudo_password: Some(Zeroizing::new("secret-pass-123".to_string())),
                ..ExecOptions::default()
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(!out.stdout.contains("secret-pass-123"));
        assert!(out.stdout.contains("[REDACTED]"));
    }

    #[test]
    fn sudo_atomic_install_script_refuses_symlinks_and_installs_atomically() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root =
                std::env::temp_dir().join(format!("fjord-sudo-script-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let staged = root.join("staged");
            let victim = root.join("victim");
            let link = root.join("link");
            std::fs::write(&staged, b"new-content").unwrap();
            std::fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, &link).unwrap();

            // Must refuse symlink target (exit 42) and leave victim untouched.
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", SUDO_ATOMIC_INSTALL_SCRIPT, "_"])
                .arg(&staged)
                .arg(&link)
                .arg("rnd1");
            let out = run_local_command_inner(
                cmd,
                Some(&root),
                ExecOptions::default(),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            assert_eq!(out.exit_code, Some(42));
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");

            // New file must be created with 0600 permissions.
            let fresh = root.join("fresh.conf");
            let mut cmd2 = Command::new("/bin/sh");
            cmd2.args(["-c", SUDO_ATOMIC_INSTALL_SCRIPT, "_"])
                .arg(&staged)
                .arg(&fresh)
                .arg("rnd2");
            let out2 = run_local_command_inner(
                cmd2,
                Some(&root),
                ExecOptions::default(),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            assert_eq!(out2.exit_code, Some(0));
            assert_eq!(std::fs::read(&fresh).unwrap(), b"new-content");
            let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
