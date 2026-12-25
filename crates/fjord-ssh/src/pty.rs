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

        let (program, default_args) = match config.program.as_deref() {
            Some(spec) if !spec.trim().is_empty() => resolve_configured_shell(spec),
            _ => default_shell(),
        };
        let user_supplied_args = config.args.is_some();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut args = config.args.unwrap_or(default_args);
        let label = shell_display_name(&program);

        #[cfg(unix)]
        let mut integration_env: Vec<(String, String)> = Vec::new();
        #[cfg(unix)]
        if !user_supplied_args && std::env::var_os("FJORD_NO_SHELL_INTEGRATION").is_none() {
            configure_unix_shell_integration(&program, &mut args, &mut integration_env);
        }
        #[cfg(not(unix))]
        let _ = user_supplied_args;

        let mut cmd = CommandBuilder::new(&program);
        for arg in &args {
            cmd.arg(arg);
        }

        if let Some(cwd) = config
            .cwd
            .filter(|p| p.is_dir())
            .or_else(|| default_home_dir().filter(|p| p.is_dir()))
        {
            cmd.cwd(cwd);
        }

        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "Fjord");
        cmd.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));

        // Clear any inherited Fjord shell-integration variables before setting our own so
        // an untrusted parent environment cannot redirect `ZDOTDIR` or Bash login sourcing.
        for internal_var in [
            "FJORD_ORIG_ZDOTDIR",
            "FJORD_USER_ZDOTDIR",
            "FJORD_ZSH_INTEGRATION_DIR",
            "FJORD_BASH_LOGIN",
        ] {
            cmd.env_remove(internal_var);
        }

        #[cfg(unix)]
        for (key, value) in &integration_env {
            cmd.env(key, value);
        }

        #[cfg(target_os = "macos")]
        {
            if std::env::var_os("LANG").is_none() {
                cmd.env("LANG", "en_US.UTF-8");
            }
        }

        for (key, value) in &config.env {
            let upper = key.to_ascii_uppercase();
            if key.is_empty()
                || key.contains('\0')
                || key.contains('=')
                || value.contains('\0')
                || upper.starts_with("FJORD_")
                || upper.starts_with("LD_")
                || upper.starts_with("DYLD_")
                || upper == "ZDOTDIR"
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
        let reader_master = Arc::clone(&master);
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
                // Release the PTY master FD once all buffered output has been drained so exited
                // panes never hold PTY file descriptors open.
                let master_to_drop = reader_master.lock().take();
                drop(master_to_drop);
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
            // Drop writer to send EOF, drop master so the OS delivers SIGHUP to the PTY
            // foreground process group (Unix) or closes ConPTY (Windows), then kill the child.
            let _ = self.writer.lock().take();
            let master_to_drop = self.master.lock().take();
            drop(master_to_drop);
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

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn is_multi_command_cli(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "cargo"
            | "docker"
            | "podman"
            | "git"
            | "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "kubectl"
            | "go"
            | "uv"
    )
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

    if is_multi_command_cli(&base_clean)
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
    // Query `comm=` first so executable paths containing spaces (e.g. `/Applications/Visual Studio Code.app/...`)
    // resolve to the real binary name instead of being split on whitespace.
    let comm_out = std::process::Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !comm_out.status.success() {
        return None;
    }
    let comm_text = String::from_utf8(comm_out.stdout).ok()?;
    let comm_line = comm_text.lines().next()?.trim();
    let label = format_process_label(&[comm_line])?;
    if !is_multi_command_cli(&label) {
        return Some(label);
    }

    // For known multi-command CLIs (cargo, git, docker, ...), extract the safe subcommand token.
    if let Ok(args_out) = std::process::Command::new("/bin/ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        && args_out.status.success()
        && let Ok(args_text) = String::from_utf8(args_out.stdout)
        && let Some(args_line) = args_text.lines().next().map(str::trim)
        && !args_line.is_empty()
    {
        let parts: Vec<&str> = args_line.split_whitespace().take(3).collect();
        if let Some(with_sub) = format_process_label(&parts) {
            return Some(with_sub);
        }
    }
    Some(label)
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
            !t.is_empty()
                && !t.contains('\0')
                && std::path::Path::new(t).is_absolute()
                && std::path::Path::new(t).is_file()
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

#[cfg(unix)]
fn resolve_configured_shell(spec: &str) -> (String, Vec<String>) {
    let trimmed = spec.trim();
    // Strict allowlist of shell identifiers only — never execute arbitrary file paths from
    // `default_shell`, since `os/<os>.json` lives in the plaintext sync folder.
    let candidate = match trimmed.to_ascii_lowercase().as_str() {
        "sh" => first_existing_path(&["/bin/sh", "/usr/bin/sh"]),
        "zsh" => first_existing_path(&["/bin/zsh", "/usr/bin/zsh", "/opt/homebrew/bin/zsh"]),
        "bash" => first_existing_path(&[
            "/opt/homebrew/bin/bash",
            "/usr/local/bin/bash",
            "/bin/bash",
            "/usr/bin/bash",
        ]),
        "fish" => first_existing_path(&[
            "/opt/homebrew/bin/fish",
            "/usr/local/bin/fish",
            "/usr/bin/fish",
        ]),
        "nu" | "nushell" => first_existing_path(&[
            "/opt/homebrew/bin/nu",
            "/usr/local/bin/nu",
            "/usr/bin/nu",
        ]),
        _ => {
            warn!(
                shell = %trimmed,
                "ignoring non-allowlisted shell specification; falling back to default shell"
            );
            None
        }
    };
    let Some(program) = candidate else {
        return default_shell();
    };
    let args = if cfg!(target_os = "macos")
        && (program.ends_with("/zsh") || program.ends_with("/bash") || program.ends_with("/fish"))
    {
        vec!["-l".to_string()]
    } else {
        Vec::new()
    };
    (program, args)
}

#[cfg(unix)]
fn first_existing_path(candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find(|p| std::path::Path::new(p).is_file())
        .map(|p| (*p).to_string())
}

/// Detect installed local shells for the Settings → Terminal shell picker (`(id, display_label)`).
#[cfg(unix)]
pub fn detect_available_shells() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if first_existing_path(&["/bin/zsh", "/usr/bin/zsh", "/opt/homebrew/bin/zsh"]).is_some() {
        out.push(("zsh".to_string(), "Zsh".to_string()));
    }
    if first_existing_path(&[
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
        "/bin/bash",
        "/usr/bin/bash",
    ])
    .is_some()
    {
        out.push(("bash".to_string(), "Bash".to_string()));
    }
    if first_existing_path(&[
        "/opt/homebrew/bin/fish",
        "/usr/local/bin/fish",
        "/usr/bin/fish",
    ])
    .is_some()
    {
        out.push(("fish".to_string(), "Fish".to_string()));
    }
    if first_existing_path(&[
        "/opt/homebrew/bin/nu",
        "/usr/local/bin/nu",
        "/usr/bin/nu",
    ])
    .is_some()
    {
        out.push(("nu".to_string(), "Nushell".to_string()));
    }
    out
}

#[cfg(unix)]
const ZSH_ENV_SHIM: &str = r#"# Fjord zsh shell integration shim (restores ZDOTDIR immediately).
if [[ -n "${FJORD_ORIG_ZDOTDIR+x}" ]]; then
  ZDOTDIR="$FJORD_ORIG_ZDOTDIR"
else
  unset ZDOTDIR
fi
if [[ -r "${ZDOTDIR:-$HOME}/.zshenv" ]]; then
  builtin source "${ZDOTDIR:-$HOME}/.zshenv"
fi
if [[ -o interactive && -n "${FJORD_ZSH_INTEGRATION_DIR:-}" ]]; then
  FJORD_USER_ZDOTDIR="${ZDOTDIR:-}"
  ZDOTDIR="$FJORD_ZSH_INTEGRATION_DIR"
fi
"#;

#[cfg(unix)]
const ZSH_PROFILE_SHIM: &str = r#"# Fjord zsh login profile forwarder.
if [[ -n "${FJORD_USER_ZDOTDIR:-}" ]]; then
  ZDOTDIR="$FJORD_USER_ZDOTDIR"
else
  unset ZDOTDIR
fi
if [[ -r "${ZDOTDIR:-$HOME}/.zprofile" ]]; then
  builtin source "${ZDOTDIR:-$HOME}/.zprofile"
fi
if [[ -o interactive && -n "${FJORD_ZSH_INTEGRATION_DIR:-}" ]]; then
  FJORD_USER_ZDOTDIR="${ZDOTDIR:-}"
  ZDOTDIR="$FJORD_ZSH_INTEGRATION_DIR"
fi
"#;

#[cfg(unix)]
const ZSH_RC_SHIM: &str = r#"# Fjord zsh interactive integration (OSC 7 CWD + OSC 133 prompt/command marks).
__fjord_int_dir="${FJORD_ZSH_INTEGRATION_DIR:-}"
if [[ -n "${FJORD_USER_ZDOTDIR:-}" ]]; then
  ZDOTDIR="$FJORD_USER_ZDOTDIR"
else
  unset ZDOTDIR
fi
# System /etc/zshrc on macOS runs before $ZDOTDIR/.zshrc and defaults HISTFILE to
# ${ZDOTDIR:-$HOME}/.zsh_history (and checks .zkbd there). Redirect HISTFILE back to the
# user's real ZDOTDIR/HOME before sourcing ~/.zshrc so Fjord shares the same zsh history
# as every other terminal.
if [[ -n "$__fjord_int_dir" && "${HISTFILE:-}" == "${__fjord_int_dir}/.zsh_history" ]]; then
  HISTFILE="${ZDOTDIR:-$HOME}/.zsh_history"
fi
if [[ -n "$__fjord_int_dir" && -r "${ZDOTDIR:-$HOME}/.zkbd/${TERM}-${VENDOR}" ]]; then
  builtin source "${ZDOTDIR:-$HOME}/.zkbd/${TERM}-${VENDOR}"
fi
unset __fjord_int_dir FJORD_ORIG_ZDOTDIR FJORD_USER_ZDOTDIR FJORD_ZSH_INTEGRATION_DIR

if [[ -r "${ZDOTDIR:-$HOME}/.zshrc" ]]; then
  builtin source "${ZDOTDIR:-$HOME}/.zshrc"
fi

if [[ -z "${__FJORD_ZSH_INTEGRATION_LOADED:-}" ]]; then
  typeset -g __FJORD_ZSH_INTEGRATION_LOADED=1
  typeset -g __fjord_cmd_ran=0

  __fjord_osc7_cwd() {
    emulate -L zsh
    setopt nomultibyte
    local p="$PWD" out="" i ch hex h="${HOST:-localhost}"
    h="${h//[^A-Za-z0-9._-]/}"
    [[ -z "$h" ]] && h="localhost"
    local LC_ALL=C
    for (( i = 1; i <= ${#p}; i++ )); do
      ch="${p[i]}"
      case "$ch" in
        [A-Za-z0-9._~/-]) out+="$ch" ;;
        *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
      esac
    done
    builtin printf '\e]7;file://%s%s\e\\' "$h" "$out"
  }

  __fjord_preexec() {
    __fjord_cmd_ran=1
    builtin printf '\e]133;C\e\\'
  }

  __fjord_precmd() {
    local ec=$?
    if (( __fjord_cmd_ran )); then
      builtin printf '\e]133;D;%d\e\\' "$ec"
      __fjord_cmd_ran=0
    fi
    __fjord_osc7_cwd
    builtin printf '\e]133;A\e\\'
  }

  autoload -Uz add-zsh-hook
  add-zsh-hook preexec __fjord_preexec
  add-zsh-hook precmd __fjord_precmd
fi
"#;

#[cfg(unix)]
const FISH_INTEGRATION_SCRIPT: &str = r#"# Fjord fish shell integration (OSC 7 CWD + OSC 133 prompt/command marks).
if status is-interactive; and not set -q __fjord_fish_integration_loaded
    set -g __fjord_fish_integration_loaded 1

    function __fjord_preexec --on-event fish_preexec
        printf '\e]133;C\e\\'
    end

    function __fjord_postexec --on-event fish_postexec
        printf '\e]133;D;%d\e\\' $status
    end

    function __fjord_prompt --on-event fish_prompt
        set -l encoded (string escape --style=url -- "$PWD" | string replace -a '%2F' '/')
        set -l safe_host (string replace -ra '[^A-Za-z0-9._-]' '' -- (hostname))
        if test -z "$safe_host"
            set safe_host localhost
        end
        printf '\e]7;file://%s%s\e\\' "$safe_host" "$encoded"
        printf '\e]133;A\e\\'
    end
end
"#;

#[cfg(unix)]
const BASH_RC_SHIM: &str = r#"# Fjord bash shell integration (compatible with bash 3.2+ on macOS and Linux).
if [ "${FJORD_BASH_LOGIN:-0}" = "1" ]; then
  [ -r /etc/profile ] && . /etc/profile
  if [ -r "$HOME/.bash_profile" ]; then
    . "$HOME/.bash_profile"
  elif [ -r "$HOME/.bash_login" ]; then
    . "$HOME/.bash_login"
  elif [ -r "$HOME/.profile" ]; then
    . "$HOME/.profile"
  fi
else
  [ -r /etc/bash.bashrc ] && . /etc/bash.bashrc
  [ -r "$HOME/.bashrc" ] && . "$HOME/.bashrc"
fi
unset FJORD_BASH_LOGIN

if [ -z "${__FJORD_BASH_INTEGRATION_LOADED:-}" ]; then
  __FJORD_BASH_INTEGRATION_LOADED=1
  __fjord_cmd_ran=0
  __fjord_in_prompt=0
  __fjord_last_ec=0

  __fjord_osc7_cwd() {
    local LC_ALL=C
    local p="$PWD" out="" i=0 len ch hex h="${HOSTNAME:-localhost}"
    h="${h//[^A-Za-z0-9._-]/}"
    [ -z "$h" ] && h="localhost"
    len=${#p}
    while [ "$i" -lt "$len" ]; do
      ch="${p:$i:1}"
      case "$ch" in
        [A-Za-z0-9._~/-]) out="${out}${ch}" ;;
        *) printf -v hex '%02X' "'$ch"; out="${out}%${hex:${#hex}-2:2}" ;;
      esac
      i=$((i + 1))
    done
    printf '\033]7;file://%s%s\033\\' "$h" "$out"
  }

  __fjord_debug_trap() {
    case "${BASH_COMMAND:-}" in
      __fjord_prompt_start|__fjord_prompt_end) return ;;
    esac
    if [ "$__fjord_in_prompt" -eq 1 ]; then
      __fjord_in_prompt=0
      __fjord_cmd_ran=1
      printf '\033]133;C\033\\'
    fi
  }

  __fjord_prompt_start() {
    __fjord_last_ec=$?
    __fjord_in_prompt=0
  }

  __fjord_prompt_end() {
    if [ "$__fjord_cmd_ran" -eq 1 ]; then
      printf '\033]133;D;%d\033\\' "$__fjord_last_ec"
      __fjord_cmd_ran=0
    fi
    __fjord_osc7_cwd
    printf '\033]133;A\033\\'
    __fjord_in_prompt=1
  }

  trap '__fjord_debug_trap' DEBUG
  if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=(__fjord_prompt_start "${PROMPT_COMMAND[@]}" __fjord_prompt_end)
  elif [ -n "${PROMPT_COMMAND:-}" ]; then
    __fjord_existing_pc="${PROMPT_COMMAND}"
    __fjord_existing_pc="${__fjord_existing_pc#"${__fjord_existing_pc%%[![:space:];]*}"}"
    __fjord_existing_pc="${__fjord_existing_pc%"${__fjord_existing_pc##*[![:space:];]}"}"
    if [ -n "$__fjord_existing_pc" ]; then
      PROMPT_COMMAND="__fjord_prompt_start;${__fjord_existing_pc};__fjord_prompt_end"
    else
      PROMPT_COMMAND="__fjord_prompt_start;__fjord_prompt_end"
    fi
    unset __fjord_existing_pc
  else
    PROMPT_COMMAND="__fjord_prompt_start;__fjord_prompt_end"
  fi
fi
"#;

#[cfg(unix)]
fn unix_shell_integration_root() -> Option<PathBuf> {
    let home = default_home_dir()?;
    #[cfg(target_os = "macos")]
    {
        Some(
            home.join("Library")
                .join("Application Support")
                .join("Fjord")
                .join("shell-integration"),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".local").join("state"));
        Some(base.join("fjord").join("shell-integration"))
    }
}

#[cfg(unix)]
fn ensure_private_integration_dir(root: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let expected_uid = crate::agent::current_user_uid()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;

    // Reject symlinks on the root ancestor itself if it already exists.
    if let Ok(rmeta) = std::fs::symlink_metadata(root) {
        if rmeta.file_type().is_symlink() || !rmeta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing symlinked shell integration root",
            ));
        }
        if rmeta.uid() != expected_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing shell integration root owned by another user",
            ));
        }
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    } else {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        let rmeta = std::fs::symlink_metadata(root)?;
        if rmeta.file_type().is_symlink() || !rmeta.file_type().is_dir() || rmeta.uid() != expected_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "shell integration root failed ownership check",
            ));
        }
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }

    let rel = target
        .strip_prefix(root)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "target outside integration root"))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing symlinked shell integration directory",
                    ));
                }
                if meta.uid() != expected_uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing shell integration directory owned by another user",
                    ));
                }
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o700).create(&cur)?;
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_private_integration_file(
    root: &std::path::Path,
    path: &std::path::Path,
    content: &str,
) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let expected_uid = crate::agent::current_user_uid()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory")
    })?;
    ensure_private_integration_dir(root, parent)?;

    // Fast path: if file already exists, verify via O_NOFOLLOW + fstat ownership/type/mode and content.
    if let Ok(lmeta) = std::fs::symlink_metadata(path) {
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing symlinked or non-regular shell integration file",
            ));
        }
        if lmeta.uid() != expected_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing shell integration file owned by another user",
            ));
        }
        if let Ok(mut existing) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            let fmeta = existing.metadata()?;
            if fmeta.file_type().is_file() && fmeta.uid() == expected_uid {
                existing.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                let mut buf = String::new();
                if existing.read_to_string(&mut buf).is_ok() && buf == content {
                    return Ok(());
                }
            }
        }
    }

    // Atomic replacement via private temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`).
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shim");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    tmp.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    tmp.write_all(content.as_bytes())?;
    tmp.sync_all()?;
    drop(tmp);
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(unix)]
fn configure_unix_shell_integration(
    program: &str,
    args: &mut Vec<String>,
    env_out: &mut Vec<(String, String)>,
) {
    let Some(root) = unix_shell_integration_root() else {
        return;
    };
    let name = shell_display_name(program).to_ascii_lowercase();
    match name.as_str() {
        "zsh" => {
            let dir = root.join("zsh");
            let ok = write_private_integration_file(&root, &dir.join(".zshenv"), ZSH_ENV_SHIM).is_ok()
                && write_private_integration_file(&root, &dir.join(".zprofile"), ZSH_PROFILE_SHIM).is_ok()
                && write_private_integration_file(&root, &dir.join(".zshrc"), ZSH_RC_SHIM).is_ok();
            if ok {
                if let Ok(orig) = std::env::var("ZDOTDIR") {
                    env_out.push(("FJORD_ORIG_ZDOTDIR".to_string(), orig));
                }
                let dir_str = dir.to_string_lossy().into_owned();
                env_out.push(("FJORD_ZSH_INTEGRATION_DIR".to_string(), dir_str.clone()));
                env_out.push(("ZDOTDIR".to_string(), dir_str));
            }
        }
        "fish" => {
            let xdg_dir = root.join("fish");
            let script = xdg_dir.join("fish").join("vendor_conf.d").join("fjord.fish");
            if write_private_integration_file(&root, &script, FISH_INTEGRATION_SCRIPT).is_ok() {
                let existing = std::env::var("XDG_DATA_DIRS")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
                let xdg_str = xdg_dir.to_string_lossy().into_owned();
                let combined = if existing.split(':').any(|p| p == xdg_str) {
                    existing
                } else {
                    format!("{xdg_str}:{existing}")
                };
                env_out.push(("XDG_DATA_DIRS".to_string(), combined));
            }
        }
        "bash" => {
            let rcfile = root.join("bash").join("fjord.bashrc");
            if write_private_integration_file(&root, &rcfile, BASH_RC_SHIM).is_ok() {
                let is_login = args.iter().any(|a| a == "-l" || a == "--login");
                args.retain(|a| a != "-l" && a != "--login");
                args.push("--rcfile".to_string());
                args.push(rcfile.to_string_lossy().into_owned());
                if is_login {
                    env_out.push(("FJORD_BASH_LOGIN".to_string(), "1".to_string()));
                }
            }
        }
        _ => {}
    }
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
    "$global:__fjord_prompt_seen=$false;",
    "function global:prompt{",
    "$ok=$?;",
    "$origEc=$global:LASTEXITCODE;",
    "$code=if($ok){0}elseif($origEc -and $origEc -ne 0){$origEc}else{1};",
    "$e=[char]27;",
    "$loc=$executionContext.SessionState.Path.CurrentLocation;",
    "$p=$loc.ProviderPath;",
    "$hasCtrl=$p -match '[\\x00-\\x1f\\x7f\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]';",
    "$osc=if(($loc.Provider.Name -eq 'FileSystem') -and (-not $hasCtrl)){\"${e}]9;9;${p}${e}\\\"}else{''};",
    "$done=if($global:__fjord_prompt_seen){\"${e}]133;D;${code}${e}\\\"}else{$global:__fjord_prompt_seen=$true;''};",
    "$mark=\"${done}${osc}${e}]133;A${e}\\\";",
    "$end=\"${e}]133;B${e}\\\";",
    "if($global:__fjord_custom){$global:LASTEXITCODE=$origEc;$body=& $global:__fjord_orig;$global:LASTEXITCODE=$origEc;return \"${mark}${body}${end}\"}",
    "$short=$p -replace '[\\x00-\\x1f\\x7f\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]','';",
    "if($HOME){",
    "$h=$HOME.TrimEnd('\\','/');",
    "if($p.Equals($h,[System.StringComparison]::OrdinalIgnoreCase)){$short='~'}",
    "elseif($p.StartsWith($h+'\\',[System.StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($h+'/',[System.StringComparison]::OrdinalIgnoreCase)){$short='~'+$p.Substring($h.Length)}",
    "}",
    "$parts=$short -split '[\\\\/]';",
    "if($parts.Length -gt 3){$short=$parts[0]+'\\...\\'+$parts[$parts.Length-2]+'\\'+$parts[$parts.Length-1]}",
    "$ac=if($ok){'32'}else{'31'};",
    "$global:LASTEXITCODE=$origEc;",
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
fn powershell_default_args() -> Vec<String> {
    if std::env::var_os("FJORD_NO_SHELL_INTEGRATION").is_some() {
        return vec!["-NoLogo".to_string()];
    }
    let encoded = encode_powershell_encoded_command(POWERSHELL_INTEGRATION_SCRIPT);
    vec![
        "-NoLogo".to_string(),
        "-NoExit".to_string(),
        "-EncodedCommand".to_string(),
        encoded,
    ]
}

#[cfg(windows)]
fn is_local_disk_path(path: &std::path::Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    )
}

#[cfg(windows)]
fn windows_system32_binary(rel: &str) -> Option<String> {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .filter(|p| is_local_disk_path(p))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let candidate = root.join("System32").join(rel);
    candidate
        .is_file()
        .then(|| candidate.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn find_pwsh() -> Option<String> {
    if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from).filter(|p| is_local_disk_path(p)) {
        let candidate = pf.join("PowerShell").join("7").join("pwsh.exe");
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    find_in_path("pwsh.exe")
}

#[cfg(windows)]
fn find_windows_powershell() -> Option<String> {
    windows_system32_binary(r"WindowsPowerShell\v1.0\powershell.exe")
        .or_else(|| find_in_path("powershell.exe"))
}

#[cfg(windows)]
fn find_windows_cmd() -> String {
    windows_system32_binary("cmd.exe").unwrap_or_else(|| {
        std::env::var("COMSPEC")
            .ok()
            .filter(|p| {
                let path = std::path::Path::new(p);
                is_local_disk_path(path)
                    && path.is_file()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe"))
            })
            .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".to_string())
    })
}

#[cfg(windows)]
fn default_shell() -> (String, Vec<String>) {
    // Prefer PowerShell 7 (`pwsh.exe`), falling back to Windows PowerShell, then `cmd.exe`.
    let ps_args = powershell_default_args();
    if let Some(pwsh) = find_pwsh() {
        (pwsh, ps_args)
    } else if let Some(ps) = find_windows_powershell() {
        (ps, ps_args)
    } else {
        (find_windows_cmd(), Vec::new())
    }
}

#[cfg(windows)]
fn resolve_configured_shell(spec: &str) -> (String, Vec<String>) {
    let trimmed = spec.trim();
    let ps_args = powershell_default_args();
    match trimmed.to_ascii_lowercase().as_str() {
        "pwsh" => {
            if let Some(p) = find_pwsh() {
                return (p, ps_args);
            }
        }
        "powershell" => {
            if let Some(p) = find_windows_powershell() {
                return (p, ps_args);
            }
        }
        "wsl" => {
            if let Some(p) = windows_system32_binary("wsl.exe").or_else(|| find_in_path("wsl.exe")) {
                return (p, Vec::new());
            }
        }
        "git-bash" => {
            if let Some(p) = find_git_bash() {
                return (p, vec!["--login".to_string(), "-i".to_string()]);
            }
        }
        "cmd" => {
            return (find_windows_cmd(), Vec::new());
        }
        _ => {
            warn!(
                shell = %trimmed,
                "ignoring non-allowlisted shell specification; falling back to default shell"
            );
        }
    }
    default_shell()
}

#[cfg(windows)]
fn find_git_bash() -> Option<String> {
    for candidate in [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ] {
        if std::path::Path::new(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    find_in_path("bash.exe")
}

/// Detect installed local shells for the Settings → Terminal shell picker (`(id, display_label)`).
#[cfg(windows)]
pub fn detect_available_shells() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if find_pwsh().is_some() {
        out.push(("pwsh".to_string(), "PowerShell 7".to_string()));
    }
    if find_windows_powershell().is_some() {
        out.push(("powershell".to_string(), "Windows PowerShell".to_string()));
    }
    if windows_system32_binary("wsl.exe").or_else(|| find_in_path("wsl.exe")).is_some() {
        out.push(("wsl".to_string(), "WSL".to_string()));
    }
    if find_git_bash().is_some() {
        out.push(("git-bash".to_string(), "Git Bash".to_string()));
    }
    out.push(("cmd".to_string(), "Command Prompt".to_string()));
    out
}

#[cfg(windows)]
fn find_in_path(binary: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() || !is_local_disk_path(&dir) {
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
        // Executable paths containing spaces must keep the real binary basename.
        assert_eq!(
            format_process_label(&["/Applications/Visual Studio Code.app/Contents/MacOS/Electron"])
                .as_deref(),
            Some("Electron")
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_shell_integration_scripts_emit_osc7_and_osc133() {
        assert!(super::ZSH_RC_SHIM.contains("setopt nomultibyte"));
        assert!(super::ZSH_RC_SHIM.contains("]7;file://"));
        assert!(super::ZSH_RC_SHIM.contains("]133;A"));
        assert!(super::ZSH_RC_SHIM.contains("]133;C"));
        assert!(super::ZSH_RC_SHIM.contains("]133;D;"));
        assert!(super::FISH_INTEGRATION_SCRIPT.contains("]7;file://"));
        assert!(super::FISH_INTEGRATION_SCRIPT.contains("]133;A"));
        assert!(super::FISH_INTEGRATION_SCRIPT.contains("]133;C"));
        assert!(super::FISH_INTEGRATION_SCRIPT.contains("]133;D;"));
        assert!(super::BASH_RC_SHIM.contains("__fjord_prompt_start"));
        assert!(super::BASH_RC_SHIM.contains("__fjord_prompt_end"));
        assert!(super::BASH_RC_SHIM.contains("]7;file://"));
        assert!(super::BASH_RC_SHIM.contains("]133;A"));
        assert!(super::BASH_RC_SHIM.contains("]133;C"));
        assert!(super::BASH_RC_SHIM.contains("]133;D;"));
    }

    #[cfg(unix)]
    #[test]
    fn zsh_integration_preserves_users_histfile_after_etc_zshrc() {
        if !std::path::Path::new("/bin/zsh").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("fjord-zsh-hist-test-{}", std::process::id()));
        let int_dir = base.join("integration");
        let fake_home = base.join("home");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&int_dir).unwrap();
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::write(int_dir.join(".zshenv"), super::ZSH_ENV_SHIM).unwrap();
        std::fs::write(int_dir.join(".zprofile"), super::ZSH_PROFILE_SHIM).unwrap();
        std::fs::write(int_dir.join(".zshrc"), super::ZSH_RC_SHIM).unwrap();
        // Simulate frameworks like Oh My Zsh that only set HISTFILE when unset.
        std::fs::write(
            fake_home.join(".zshrc"),
            "[ -z \"$HISTFILE\" ] && HISTFILE=\"$HOME/.zsh_history\"\n",
        )
        .unwrap();

        let out = std::process::Command::new("/bin/zsh")
            .args(["-l", "-i", "-c", "printf '%s|%s' \"$HISTFILE\" \"${ZDOTDIR:-}\""])
            .env("HOME", &fake_home)
            .env("ZDOTDIR", &int_dir)
            .env("FJORD_ZSH_INTEGRATION_DIR", &int_dir)
            .env_remove("FJORD_ORIG_ZDOTDIR")
            .env_remove("HISTFILE")
            .output()
            .expect("run zsh with fjord integration");
        let _ = std::fs::remove_dir_all(&base);

        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected_hist = fake_home.join(".zsh_history").to_string_lossy().into_owned();
        assert_eq!(stdout, format!("{expected_hist}|"));
    }

    #[cfg(unix)]
    #[test]
    fn zsh_and_bash_osc7_percent_encode_utf8_paths_losslessly() {
        // Verify Zsh (`nomultibyte`) encodes `/tmp/åäö dir` to valid UTF-8 percent escapes.
        if std::path::Path::new("/bin/zsh").is_file() {
            let script = r#"
                __fjord_osc7_cwd() {
                  emulate -L zsh
                  setopt nomultibyte
                  local p="$1" out="" i ch hex
                  local LC_ALL=C
                  for (( i = 1; i <= ${#p}; i++ )); do
                    ch="${p[i]}"
                    case "$ch" in
                      [A-Za-z0-9._~/-]) out+="$ch" ;;
                      *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
                    esac
                  done
                  builtin printf '%s' "$out"
                }
                __fjord_osc7_cwd '/tmp/åäö dir'
            "#;
            let out = std::process::Command::new("/bin/zsh")
                .args(["-f", "-c", script])
                .output()
                .expect("run zsh");
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "/tmp/%C3%A5%C3%A4%C3%B6%20dir"
            );
        }

        // Verify Bash (`local LC_ALL=C` before `len=${#p}`) does not truncate UTF-8 paths.
        if std::path::Path::new("/bin/bash").is_file() {
            let script = r#"
                __fjord_osc7_cwd() {
                  local LC_ALL=C
                  local p="$1" out="" i=0 len ch hex
                  len=${#p}
                  while [ "$i" -lt "$len" ]; do
                    ch="${p:$i:1}"
                    case "$ch" in
                      [A-Za-z0-9._~/-]) out="${out}${ch}" ;;
                      *) printf -v hex '%02X' "'$ch"; out="${out}%${hex:${#hex}-2:2}" ;;
                    esac
                    i=$((i + 1))
                  done
                  printf '%s' "$out"
                }
                __fjord_osc7_cwd '/tmp/åäö dir'
            "#;
            let out = std::process::Command::new("/bin/bash")
                .args(["--norc", "--noprofile", "-c", script])
                .output()
                .expect("run bash");
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "/tmp/%C3%A5%C3%A4%C3%B6%20dir"
            );
        }
    }

    #[test]
    fn pty_spawn_falls_back_cleanly_when_configured_cwd_is_missing() {
        let missing = std::env::temp_dir().join(format!(
            "fjord-nonexistent-cwd-{}",
            std::process::id()
        ));
        let cfg = super::LocalPtyConfig {
            program: if cfg!(unix) {
                Some("sh".to_string())
            } else {
                None
            },
            args: if cfg!(unix) {
                Some(vec!["-c".to_string(), "echo ok".to_string()])
            } else {
                None
            },
            cwd: Some(missing),
            ..Default::default()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let session = super::LocalPtySession::spawn(cfg, |_| {}, move |exit| {
            let _ = tx.send(exit);
        })
        .expect("spawn should fall back to home dir when cwd does not exist");
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
        drop(session);
    }

    #[test]
    fn resolve_configured_shell_rejects_arbitrary_executable_paths() {
        let (default_prog, _) = super::default_shell();
        let (evil_prog, _) = super::resolve_configured_shell("/bin/echo");
        assert_eq!(evil_prog, default_prog);
        let (evil_prog2, _) = super::resolve_configured_shell("/tmp/attacker-payload.sh");
        assert_eq!(evil_prog2, default_prog);
    }
}
