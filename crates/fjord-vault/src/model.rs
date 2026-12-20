//! Encrypted vault data models for hosts, groups, snippets, port forwards, and settings.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current UTC Unix timestamp in milliseconds.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Saved SSH host profile stored as its own encrypted file (`hosts/<id>.fjord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub group_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional color tag name (e.g. `"red"`, `"amber"`, `"green"`, `"blue"`, `"purple"`, `"cyan"`).
    #[serde(default)]
    pub color: Option<String>,
    /// Optional bastion / jump host UUID from this vault (`ProxyJump`).
    #[serde(default)]
    pub jump_host_id: Option<Uuid>,
    /// Opt-in SSH agent forwarding (`ForwardAgent`, `auth-agent-req@openssh.com`). Off by default.
    #[serde(default)]
    pub forward_agent: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl HostProfile {
    pub fn new(
        name: impl Into<String>,
        hostname: impl Into<String>,
        port: u16,
        username: Option<String>,
        group_id: Option<Uuid>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            hostname: hostname.into(),
            port,
            username,
            group_id,
            tags: Vec::new(),
            color: None,
            jump_host_id: None,
            forward_agent: false,
            notes: String::new(),
            updated_at: now_millis(),
            deleted: false,
        }
    }

    /// Display target string such as `alice@prod.example.com:2222`.
    pub fn display_target(&self) -> String {
        let user_prefix = self
            .username
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|u| format!("{u}@"))
            .unwrap_or_default();
        if self.port == 22 {
            format!("{user_prefix}{}", self.hostname)
        } else {
            format!("{user_prefix}{}:{}", self.hostname, self.port)
        }
    }
}

/// Logical folder/group for organizing hosts (`groups/<id>.fjord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl HostGroup {
    pub fn new(name: impl Into<String>, parent_id: Option<Uuid>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            parent_id,
            updated_at: now_millis(),
            deleted: false,
        }
    }
}

/// Reusable terminal command snippet (`snippets/<id>.fjord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Uuid,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl Snippet {
    pub fn new(
        name: impl Into<String>,
        command: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            command: command.into(),
            description: description.into(),
            updated_at: now_millis(),
            deleted: false,
        }
    }
}

/// Direction of an SSH port-forwarding rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardDirection {
    /// Local port forward (`ssh -L bind_host:bind_port:target_host:target_port`).
    Local,
    /// Remote port forward (`ssh -R bind_host:bind_port:target_host:target_port`).
    Remote,
    /// Dynamic SOCKS5 proxy (`ssh -D bind_host:bind_port`, RFC 1928).
    Dynamic,
}

/// Saved SSH port-forwarding rule (`forwards/<id>.fjord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: Uuid,
    pub name: String,
    pub host_id: Option<Uuid>,
    pub direction: ForwardDirection,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl PortForwardRule {
    pub fn new_local(
        name: impl Into<String>,
        host_id: Option<Uuid>,
        bind_port: u16,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            host_id,
            direction: ForwardDirection::Local,
            bind_host: "127.0.0.1".to_string(),
            bind_port,
            target_host: target_host.into(),
            target_port,
            updated_at: now_millis(),
            deleted: false,
        }
    }

    pub fn new_remote(
        name: impl Into<String>,
        host_id: Option<Uuid>,
        remote_bind_port: u16,
        local_target_host: impl Into<String>,
        local_target_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            host_id,
            direction: ForwardDirection::Remote,
            bind_host: "127.0.0.1".to_string(),
            bind_port: remote_bind_port,
            target_host: local_target_host.into(),
            target_port: local_target_port,
            updated_at: now_millis(),
            deleted: false,
        }
    }

    pub fn new_dynamic(
        name: impl Into<String>,
        host_id: Option<Uuid>,
        bind_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            host_id,
            direction: ForwardDirection::Dynamic,
            bind_host: "127.0.0.1".to_string(),
            bind_port,
            target_host: String::new(),
            target_port: 0,
            updated_at: now_millis(),
            deleted: false,
        }
    }

    pub fn summary(&self) -> String {
        match self.direction {
            ForwardDirection::Local => format!(
                "-L {}:{} -> {}:{}",
                self.bind_host, self.bind_port, self.target_host, self.target_port
            ),
            ForwardDirection::Remote => format!(
                "-R {}:{} -> {}:{}",
                self.bind_host, self.bind_port, self.target_host, self.target_port
            ),
            ForwardDirection::Dynamic => {
                format!("-D {}:{} (SOCKS5)", self.bind_host, self.bind_port)
            }
        }
    }
}

/// Synced encrypted application preferences (`settings.fjord`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultSettings {
    pub font_size: f32,
    #[serde(default = "default_line_height")]
    pub line_height: f32,
    #[serde(default = "default_font_weight")]
    pub font_weight: String,
    #[serde(default)]
    pub font_ligatures: bool,
    #[serde(default = "default_scrollback_lines")]
    pub scrollback_lines: usize,
    pub default_username: Option<String>,
    #[serde(default = "default_ui_theme")]
    pub ui_theme: String,
    #[serde(default = "default_color_scheme")]
    pub color_scheme: String,
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
    #[serde(default)]
    pub updated_at: u64,
}

fn default_line_height() -> f32 {
    1.0
}

fn default_font_weight() -> String {
    "normal".to_string()
}

fn default_scrollback_lines() -> usize {
    10_000
}

fn default_ui_theme() -> String {
    "minimal".to_string()
}

fn default_color_scheme() -> String {
    "pitch-black".to_string()
}

fn default_cursor_style() -> String {
    "block".to_string()
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            font_size: 13.0,
            line_height: default_line_height(),
            font_weight: default_font_weight(),
            font_ligatures: false,
            scrollback_lines: default_scrollback_lines(),
            default_username: None,
            ui_theme: default_ui_theme(),
            color_scheme: default_color_scheme(),
            cursor_style: default_cursor_style(),
            updated_at: 0,
        }
    }
}

/// Read-only in-memory snapshot of all active (non-deleted) objects in the unlocked vault.
#[derive(Debug, Clone, Default)]
pub struct VaultSnapshot {
    pub hosts: Vec<HostProfile>,
    pub groups: Vec<HostGroup>,
    pub snippets: Vec<Snippet>,
    pub forwards: Vec<PortForwardRule>,
    pub settings: VaultSettings,
}
