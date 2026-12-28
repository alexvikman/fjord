//! Built-in, security-hardened Model Context Protocol (MCP) server for Fjord.

pub mod broker;
pub mod local_exec;
pub mod policy;
pub mod protocol;
pub mod transport;
pub mod ui;

use std::fmt;
use std::path::PathBuf;
use std::time::Instant;

use uuid::Uuid;
use zeroize::Zeroizing;

/// Whether a shared terminal pane is local or an active remote SSH session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTargetKind {
    Local,
    Ssh,
}

impl SessionTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ssh => "ssh",
        }
    }
}

/// Machine-local MCP policy snapshot synchronized from `LocalAppConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpPolicyConfig {
    pub enabled: bool,
    pub default_grant_mins: u16,
    pub allow_local_sessions: bool,
    pub allow_readonly_auto_approve: bool,
    pub vault_dir: PathBuf,
}

impl Default for McpPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_grant_mins: 15,
            allow_local_sessions: true,
            allow_readonly_auto_approve: false,
            vault_dir: fjord_vault::default_vault_dir(),
        }
    }
}

/// Snapshot of a currently shared session exposed to UI & MCP `list_shared_sessions`.
#[derive(Debug, Clone)]
pub struct SharedSessionInfo {
    pub pane_id: Uuid,
    pub kind: SessionTargetKind,
    pub label: String,
    pub cwd: Option<String>,
    pub expires_at: Instant,
    pub allow_readonly_auto_approve: bool,
    pub active_ops: usize,
}

impl SharedSessionInfo {
    pub fn remaining_secs(&self) -> u64 {
        self.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }
}

/// State of the target file prior to a proposed edit (so unreadable root-owned files are never
/// mislabeled as "(new file)").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEditExistingState {
    Existing,
    NewFile,
    Unreadable(String),
}

/// What kind of approval prompt Fjord needs to display to the user.
#[derive(Debug, Clone)]
pub enum ApprovalKind {
    /// First-time pairing confirmation for a newly connected local MCP client process.
    ClientPairing {
        client_name: String,
        peer_pid: Option<u32>,
        peer_exe: Option<String>,
        parent_pid: Option<u32>,
        parent_exe: Option<String>,
    },
    /// Explicit approval to run a command on a shared pane.
    RunCommand {
        pane_id: Uuid,
        target_kind: SessionTargetKind,
        target_label: String,
        resolved_cwd: Option<String>,
        command_display: String,
        had_hidden_chars: bool,
        reason: String,
        uses_sudo: bool,
        allows_sudo_password_input: bool,
        policy_note: String,
        can_enable_readonly_auto: bool,
    },
    /// Explicit approval to read a sensitive file path.
    ReadFile {
        pane_id: Uuid,
        target_kind: SessionTargetKind,
        target_label: String,
        path: String,
        policy_note: String,
    },
    /// Explicit diff approval to write/replace a file.
    FileEdit {
        pane_id: Uuid,
        target_kind: SessionTargetKind,
        target_label: String,
        path: String,
        reason: String,
        use_sudo: bool,
        existing_state: FileEditExistingState,
        had_hidden_chars: bool,
        line_ending_note: Option<String>,
        diff_lines: Vec<Option<policy::DiffLine>>,
        added_lines: usize,
        removed_lines: usize,
    },
}

/// User decision returned from Fjord's native approval modal.
///
/// Uses a manual `Debug` impl so `sudo_password` is never printed in plaintext logs.
pub enum ApprovalDecision {
    Approved {
        sudo_password: Option<Zeroizing<String>>,
        enable_readonly_auto_approve: bool,
    },
    Denied {
        reason: String,
    },
}

impl fmt::Debug for ApprovalDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Approved {
                sudo_password,
                enable_readonly_auto_approve,
            } => f
                .debug_struct("Approved")
                .field(
                    "sudo_password",
                    &sudo_password.as_ref().map(|_| "[REDACTED]"),
                )
                .field("enable_readonly_auto_approve", enable_readonly_auto_approve)
                .finish(),
            Self::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
        }
    }
}

/// Pending approval item queued for the focused Fjord window.
pub struct PendingApproval {
    pub id: Uuid,
    pub client_label: String,
    pub kind: ApprovalKind,
}

/// Outcome recorded in the in-memory MCP audit/activity log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    AutoApproved,
    Approved,
    Denied,
    HardDenied,
    Error,
}

impl AuditOutcome {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AutoApproved => "AUTO",
            Self::Approved => "APPROVED",
            Self::Denied => "DENIED",
            Self::HardDenied => "BLOCKED",
            Self::Error => "ERROR",
        }
    }
}

/// Single entry in the bounded live MCP activity log shown inside Fjord.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub timestamp_utc: String,
    pub client_label: String,
    pub target_kind: Option<SessionTargetKind>,
    pub target_label: String,
    pub tool: String,
    pub summary: String,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}
