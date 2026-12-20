//! Session transport layer for Fjord.
//!
//! Provides a unified transport abstraction for both local PTY shells and
//! native Rust SSH, SFTP, and port-forwarding sessions.

#![forbid(unsafe_code)]

pub mod agent;
pub mod forward;
pub mod known_hosts;
pub mod pty;
pub mod sftp;
pub mod ssh;
pub mod ssh_config;

pub use ssh::sanitize_terminal_text;

use std::fmt;
use thiserror::Error;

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

/// Exit information reported when a session terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExit {
    pub code: Option<u32>,
    /// Optional POSIX signal name (without `SIG` prefix) from RFC 4254 `exit-signal`.
    pub signal: Option<String>,
}

impl SessionExit {
    pub const fn from_code(code: Option<u32>) -> Self {
        Self { code, signal: None }
    }

    pub fn from_signal(signal: impl Into<String>) -> Self {
        Self {
            code: None,
            signal: Some(signal.into()),
        }
    }
}

impl fmt::Display for SessionExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.signal, self.code) {
            (Some(sig), Some(code)) => write!(f, "terminated by SIG{sig} (status {code})"),
            (Some(sig), None) => write!(f, "terminated by SIG{sig}"),
            (None, Some(code)) => write!(f, "exited with status {code}"),
            (None, None) => write!(f, "exited"),
        }
    }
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
}
