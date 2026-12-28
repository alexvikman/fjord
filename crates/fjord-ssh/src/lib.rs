//! Session transport layer for Fjord.
//!
//! Provides a unified transport abstraction for both local PTY shells and
//! native Rust SSH, SFTP, and port-forwarding sessions.

#![forbid(unsafe_code)]

pub mod agent;
pub mod forward;
pub mod keys;
pub mod known_hosts;
#[cfg(any(test, feature = "probe"))]
pub mod loopback;
pub mod profiler;
pub mod proxy;
pub mod pty;
pub mod scp;
pub mod sftp;
pub mod ssh;
pub mod ssh_config;

pub use proxy::{SshProxyConfig, SshProxyKind};
pub use ssh::sanitize_terminal_text;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

/// Terminal dimensions in cells and pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSize {
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

impl SessionSize {
    pub const fn new(cols: u16, rows: u16) -> Self {
        Self {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    pub const fn with_pixels(
        cols: u16,
        rows: u16,
        pixel_width: u16,
        pixel_height: u16,
    ) -> Self {
        Self {
            cols,
            rows,
            pixel_width,
            pixel_height,
        }
    }
}

impl Default for SessionSize {
    fn default() -> Self {
        Self::new(100, 30)
    }
}

/// Classification of how a local or remote session terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionExitKind {
    /// Normal shell / process exit (e.g. `exit`, `Ctrl+D`, or remote RFC 4254 `exit-status`).
    #[default]
    Clean,
    /// Established remote session dropped unexpectedly (server reboot, network/VPN interruption,
    /// keepalive timeout, or remote `exit-signal`). Eligible for automatic reconnection.
    Disconnected,
    /// Network / transport connection failed before establishing a shell (retryable).
    ConnectionFailed,
    /// Non-retryable failure (authentication rejected, host key verification failed, invalid target).
    AuthOrPolicyFailed,
    /// Explicitly closed by the local user.
    ClosedByUser,
}

/// Exit information reported when a session terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExit {
    pub code: Option<u32>,
    /// Optional POSIX signal name (without `SIG` prefix) from RFC 4254 `exit-signal`.
    pub signal: Option<String>,
    /// Why the session ended (clean exit vs unexpected disconnect vs connection failure).
    pub kind: SessionExitKind,
    /// Concise human-readable reason for disconnect or connection failure, if any.
    pub error_summary: Option<String>,
    /// Structured, sanitized connection / disconnect log lines captured for this attempt.
    pub log_lines: Vec<String>,
}

impl SessionExit {
    pub const fn from_code(code: Option<u32>) -> Self {
        Self {
            code,
            signal: None,
            kind: SessionExitKind::Clean,
            error_summary: None,
            log_lines: Vec::new(),
        }
    }

    pub fn from_signal(signal: impl Into<String>) -> Self {
        let sig = signal.into();
        let summary = format!("Remote process terminated by SIG{sig}");
        Self {
            code: None,
            signal: Some(sig),
            kind: SessionExitKind::Disconnected,
            error_summary: Some(summary),
            log_lines: Vec::new(),
        }
    }

    pub fn disconnected(
        signal: Option<String>,
        reason: impl Into<String>,
        log_lines: Vec<String>,
    ) -> Self {
        Self {
            code: None,
            signal,
            kind: SessionExitKind::Disconnected,
            error_summary: Some(reason.into()),
            log_lines,
        }
    }

    pub fn connection_failed(
        retryable: bool,
        reason: impl Into<String>,
        log_lines: Vec<String>,
    ) -> Self {
        Self {
            code: Some(255),
            signal: None,
            kind: if retryable {
                SessionExitKind::ConnectionFailed
            } else {
                SessionExitKind::AuthOrPolicyFailed
            },
            error_summary: Some(reason.into()),
            log_lines,
        }
    }

    pub const fn closed_by_user() -> Self {
        Self {
            code: Some(0),
            signal: None,
            kind: SessionExitKind::ClosedByUser,
            error_summary: None,
            log_lines: Vec::new(),
        }
    }
}

impl fmt::Display for SessionExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(summary) = &self.error_summary
            && !summary.is_empty()
        {
            return write!(f, "{summary}");
        }
        match (&self.signal, self.code) {
            (Some(sig), Some(code)) => write!(f, "terminated by SIG{sig} (status {code})"),
            (Some(sig), None) => write!(f, "terminated by SIG{sig}"),
            (None, Some(code)) => write!(f, "exited with status {code}"),
            (None, None) => write!(f, "disconnected"),
        }
    }
}

/// POSIX signal sent to a remote SSH session via RFC 4254 §6.9 (`signal` channel request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshSignal {
    Int,
    Term,
    Kill,
    Hup,
    Quit,
    Usr1,
    Usr2,
}

impl SshSignal {
    pub const fn as_name(self) -> &'static str {
        match self {
            Self::Int => "SIGINT",
            Self::Term => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Hup => "SIGHUP",
            Self::Quit => "SIGQUIT",
            Self::Usr1 => "SIGUSR1",
            Self::Usr2 => "SIGUSR2",
        }
    }
}

/// Options controlling a non-interactive remote `exec` command over an active SSH session.
#[derive(Clone)]
pub struct ExecOptions {
    /// Hard wall-clock timeout before the channel is aborted.
    pub timeout: Duration,
    /// Maximum bytes captured from stdout before truncation.
    pub max_stdout_bytes: usize,
    /// Maximum bytes captured from stderr before truncation.
    pub max_stderr_bytes: usize,
    /// Optional password entered locally by the user in Fjord for `sudo -k -S` authentication
    /// (skipped automatically if `sudo -n true` succeeds on a `NOPASSWD` host).
    /// Never logged, echoed, or returned to MCP clients.
    pub sudo_password: Option<Zeroizing<String>>,
}

impl fmt::Debug for ExecOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOptions")
            .field("timeout", &self.timeout)
            .field("max_stdout_bytes", &self.max_stdout_bytes)
            .field("max_stderr_bytes", &self.max_stderr_bytes)
            .field(
                "sudo_password",
                &self.sudo_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Lightweight remote `lstat` metadata returned over SFTP (distinguishing NotFound vs symlink).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteFileStat {
    pub size: u64,
    pub permissions: u32,
    pub is_dir: bool,
    pub is_symlink: bool,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 32 * 1024,
            sudo_password: None,
        }
    }
}

/// Result of executing a command over a multiplexed SSH `exec` channel or local subprocess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub signal: Option<String>,
    pub truncated: bool,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Bounded file contents read over an active session (SFTP or local filesystem).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileContent {
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub total_size: Option<u64>,
}

/// Errors produced by session transports.
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("failed to open PTY: {0}")]
    OpenPty(String),

    #[error("failed to spawn process `{program}`: {source}")]
    Spawn {
        program: String,
        #[source]
        source: anyhow::Error,
    },

    #[error("failed to write to session: {0}")]
    Write(#[from] std::io::Error),

    #[error("failed to resize session: {0}")]
    Resize(String),

    #[error("session is closed")]
    Closed,

    #[error("{0}")]
    Unsupported(String),
}

/// Control handle for writing input to, resizing, and closing an active session.
pub trait SessionTransport: Send + Sync {
    /// Write raw bytes (keyboard input, escape responses, pasted text) to the session.
    fn write(&self, data: &[u8]) -> Result<(), SessionError>;

    /// Notify the underlying PTY or remote SSH channel of a size change.
    fn resize(&self, size: SessionSize) -> Result<(), SessionError>;

    /// Terminate the session cleanly.
    fn close(&self);

    /// Display label describing this transport (e.g. shell name or host).
    fn label(&self) -> String;

    /// Send an explicit POSIX signal over the remote SSH channel (RFC 4254 §6.9).
    fn send_signal(&self, _signal: SshSignal) -> Result<(), SessionError> {
        Err(SessionError::Unsupported(
            "Explicit SSH signals are only supported on active SSH sessions".to_string(),
        ))
    }

    /// Trigger an immediate SSH transport key re-exchange (RFC 4253 §9).
    fn request_rekey(&self) -> Result<(), SessionError> {
        Err(SessionError::Unsupported(
            "SSH transport rekey is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Live, sanitized per-session protocol event log (host key, auth, channel, rekey, signals).
    fn ssh_event_log(&self) -> Vec<String> {
        Vec::new()
    }

    /// Best-effort OS-level current working directory of the foreground/shell process,
    /// used as a fallback when the shell has not emitted `OSC 7` or `OSC 9;9`.
    fn working_dir(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Best-effort name of the currently running foreground application (e.g. `zsh`, `nvim`,
    /// `cargo test`, `docker compose`).
    fn foreground_process(&self) -> Option<String> {
        None
    }

    /// Execute a non-interactive command over a multiplexed SSH `exec` channel on this active session.
    fn exec_command(
        &self,
        _command: &str,
        _opts: ExecOptions,
        _cancel: Arc<AtomicBool>,
    ) -> Result<ExecOutput, SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed remote exec is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Read a remote file over a multiplexed SFTP channel on this active SSH session.
    fn read_remote_file(
        &self,
        _path: &str,
        _max_bytes: usize,
    ) -> Result<SessionFileContent, SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP file read is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Write a remote file over a multiplexed SFTP channel on this active SSH session.
    fn write_remote_file(&self, _path: &str, _content: &[u8]) -> Result<(), SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP file write is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Create a brand-new `0600` (`O_CREAT | O_EXCL`) remote file over SFTP.
    fn write_remote_file_private_new(
        &self,
        _path: &str,
        _content: &[u8],
    ) -> Result<(), SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP private file creation is only supported on active SSH sessions"
                .to_string(),
        ))
    }

    /// Remove a remote file over SFTP (used to guarantee cleanup of temporary staging files).
    fn remove_remote_file(&self, _path: &str) -> Result<(), SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP file removal is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Resolve a remote path canonically via SFTP `SSH_FXP_REALPATH`.
    fn realpath_remote(&self, _path: &str) -> Result<String, SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP realpath is only supported on active SSH sessions".to_string(),
        ))
    }

    /// Query remote path metadata via SFTP `SSH_FXP_LSTAT` (`Ok(None)` strictly on `SSH_FX_NO_SUCH_FILE`).
    fn lstat_remote(&self, _path: &str) -> Result<Option<RemoteFileStat>, SessionError> {
        Err(SessionError::Unsupported(
            "Multiplexed SFTP lstat is only supported on active SSH sessions".to_string(),
        ))
    }
}
