//! Encrypted vault data models for hosts, groups, snippets, port forwards, and device backups.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

/// Canonical OS identifier used for per-OS encrypted vault profiles (`os/<os>.fjord`).
pub const fn current_os_id() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Current UTC Unix timestamp in milliseconds.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Saved SSH host profile stored as its own encrypted file (`hosts/<id>.fjord`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    /// Optional password stored encrypted inside `hosts/<id>.fjord` (SSH agent keys are still tried first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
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
    /// Optional SHA-256 fingerprint (`SHA256:...`) pinning authentication to a specific SSH agent key.
    #[serde(default)]
    pub ssh_key_fingerprint: Option<String>,
    /// Cached display name for the pinned SSH key (e.g. `id_ed25519` from 1Password SSH Agent).
    #[serde(default)]
    pub ssh_key_label: Option<String>,
    /// Optional outbound HTTP CONNECT or SOCKS5 proxy URL (`http://...` or `socks5://...`),
    /// stored encrypted inside `hosts/<id>.fjord`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Optional RFC 4254 §6.4 SSH environment variables (`SetEnv`) sent when opening the shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_vars: Vec<(String, String)>,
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
            password: None,
            group_id,
            tags: Vec::new(),
            color: None,
            jump_host_id: None,
            forward_agent: false,
            ssh_key_fingerprint: None,
            ssh_key_label: None,
            proxy: None,
            env_vars: Vec::new(),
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

impl fmt::Debug for HostProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("hostname", &"[REDACTED]")
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field(
                "has_password",
                &self.password.as_deref().is_some_and(|p| !p.is_empty()),
            )
            .field(
                "has_proxy",
                &self.proxy.as_deref().is_some_and(|p| !p.is_empty()),
            )
            .field("env_var_count", &self.env_vars.len())
            .field("forward_agent", &self.forward_agent)
            .field("deleted", &self.deleted)
            .finish()
    }
}

impl Zeroize for HostProfile {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.hostname.zeroize();
        self.port.zeroize();
        if let Some(ref mut u) = self.username {
            u.zeroize();
        }
        self.username = None;
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        self.password = None;
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        if let Some(ref mut c) = self.color {
            c.zeroize();
        }
        self.color = None;
        self.group_id = None;
        self.jump_host_id = None;
        self.forward_agent = false;
        self.notes.zeroize();
        if let Some(ref mut proxy) = self.proxy {
            proxy.zeroize();
        }
        self.proxy = None;
        for (k, v) in &mut self.env_vars {
            k.zeroize();
            v.zeroize();
        }
        self.env_vars.clear();
        if let Some(fp) = &mut self.ssh_key_fingerprint {
            fp.zeroize();
        }
        if let Some(lbl) = &mut self.ssh_key_label {
            lbl.zeroize();
        }
    }
}

impl Drop for HostProfile {
    fn drop(&mut self) {
        self.zeroize();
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

impl Zeroize for HostGroup {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.parent_id = None;
    }
}

impl Drop for HostGroup {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Reusable terminal command snippet (`snippets/<id>.fjord`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl fmt::Debug for Snippet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snippet")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("command", &"[REDACTED]")
            .field("description", &"[REDACTED]")
            .field("deleted", &self.deleted)
            .finish()
    }
}

impl Zeroize for Snippet {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.command.zeroize();
        self.description.zeroize();
    }
}

impl Drop for Snippet {
    fn drop(&mut self) {
        self.zeroize();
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

impl Zeroize for PortForwardRule {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.host_id = None;
        self.direction = ForwardDirection::Local;
        self.bind_host.zeroize();
        self.bind_port.zeroize();
        self.target_host.zeroize();
        self.target_port.zeroize();
    }
}

impl Drop for PortForwardRule {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Per-device encrypted session backup (`devices/<device-id>.fjord`).
///
/// Each machine writes only to its own UUID file, avoiding cloud-sync conflicts while backing up
/// window geometry, open tabs, split layouts, custom tab names, and working directories for easy
/// recovery after reinstalling an OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub id: Uuid,
    pub name: String,
    pub os: String,
    #[serde(default)]
    pub window_state_json: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl DeviceProfile {
    pub fn sanitize(&mut self) {
        let clean_name: String = self
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let trimmed = clean_name.trim().to_string();
        self.name = if trimmed.is_empty() {
            "Unnamed Device".to_string()
        } else {
            trimmed
        };
        self.os = match self.os.trim().to_ascii_lowercase().as_str() {
            "macos" => "macos".to_string(),
            "windows" => "windows".to_string(),
            _ => "linux".to_string(),
        };
        if let Some(ref json) = self.window_state_json
            && json.len() > 256 * 1024
        {
            self.window_state_json = None;
        }
    }
}

impl Zeroize for DeviceProfile {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.os.zeroize();
        if let Some(ref mut ws) = self.window_state_json {
            ws.zeroize();
        }
        self.window_state_json = None;
    }
}

impl Drop for DeviceProfile {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Read-only in-memory snapshot of all active (non-deleted) objects in the unlocked vault.
#[derive(Clone, Default)]
pub struct VaultSnapshot {
    pub hosts: Vec<HostProfile>,
    pub groups: Vec<HostGroup>,
    pub snippets: Vec<Snippet>,
    pub forwards: Vec<PortForwardRule>,
    pub devices: Vec<DeviceProfile>,
}

impl VaultSnapshot {
    /// Return a copy omitting all host profiles (and saved SSH passwords) for surfaces such as
    /// Snippets & Port Forwards that never need host credentials.
    pub fn without_hosts(&self) -> Self {
        Self {
            hosts: Vec::new(),
            groups: self.groups.clone(),
            snippets: self.snippets.clone(),
            forwards: self.forwards.clone(),
            devices: self.devices.clone(),
        }
    }
}

impl fmt::Debug for VaultSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSnapshot")
            .field("hosts_count", &self.hosts.len())
            .field("groups_count", &self.groups.len())
            .field("snippets_count", &self.snippets.len())
            .field("forwards_count", &self.forwards.len())
            .finish()
    }
}

impl Zeroize for VaultSnapshot {
    fn zeroize(&mut self) {
        for h in &mut self.hosts {
            h.zeroize();
        }
        self.hosts.clear();
        for g in &mut self.groups {
            g.zeroize();
        }
        self.groups.clear();
        for s in &mut self.snippets {
            s.zeroize();
        }
        self.snippets.clear();
        for f in &mut self.forwards {
            f.zeroize();
        }
        self.forwards.clear();
        for d in &mut self.devices {
            d.zeroize();
        }
        self.devices.clear();
    }
}

impl Drop for VaultSnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}
