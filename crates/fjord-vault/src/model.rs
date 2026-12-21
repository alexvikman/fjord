//! Encrypted vault data models for hosts, groups, snippets, port forwards, and settings.

use std::collections::BTreeMap;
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
            ssh_key_fingerprint: None,
            ssh_key_label: None,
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
    #[serde(default)]
    pub sftp_theme: Option<String>,
    #[serde(default)]
    pub settings_theme: Option<String>,
    #[serde(default = "default_sftp_date_format")]
    pub sftp_date_format: String,
    #[serde(default)]
    pub sftp_folders_first: bool,
    #[serde(default = "default_true")]
    pub sftp_col_size: bool,
    #[serde(default = "default_true")]
    pub sftp_col_date: bool,
    #[serde(default)]
    pub sftp_col_kind: bool,
    #[serde(default)]
    pub sftp_col_permissions: bool,
    /// Set to `true` once written by a version that syncs per-surface themes & SFTP display prefs.
    #[serde(default)]
    pub sftp_prefs_synced: bool,
    /// Cross-platform terminal, SSH, vault-lock, and update preferences.
    #[serde(default = "default_true")]
    pub open_new_tab_in_cwd: bool,
    #[serde(default = "default_true")]
    pub restore_session_on_startup: bool,
    #[serde(default = "default_true")]
    pub highlight_tab_activity: bool,
    #[serde(default = "default_true")]
    pub confirm_before_quit: bool,
    #[serde(default)]
    pub confirm_quit_always: bool,
    #[serde(default = "default_true")]
    pub confirm_multiline_paste: bool,
    #[serde(default)]
    pub copy_on_select: bool,
    #[serde(default = "default_host_key_policy")]
    pub host_key_policy: String,
    #[serde(default = "default_ssh_keepalive_secs")]
    pub ssh_keepalive_secs: u16,
    #[serde(default = "default_vault_auto_lock_mins")]
    pub vault_auto_lock_mins: u16,
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Set to `true` once written by a version that syncs the extended cross-platform prefs above.
    #[serde(default)]
    pub extended_prefs_synced: bool,
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
    #[serde(default)]
    pub updated_at: u64,
}

fn default_true() -> bool {
    true
}

fn default_sftp_date_format() -> String {
    "readable".to_string()
}

fn default_host_key_policy() -> String {
    "tofu".to_string()
}

fn default_ssh_keepalive_secs() -> u16 {
    30
}

fn default_vault_auto_lock_mins() -> u16 {
    30
}

fn default_update_channel() -> String {
    "stable".to_string()
}

fn default_line_height() -> f32 {
    1.25
}

fn default_font_weight() -> String {
    "normal".to_string()
}

fn default_scrollback_lines() -> usize {
    10_000
}

fn default_ui_theme() -> String {
    "slate".to_string()
}

fn default_color_scheme() -> String {
    "slate-dark".to_string()
}

fn default_cursor_style() -> String {
    "block".to_string()
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            font_size: 12.5,
            line_height: default_line_height(),
            font_weight: default_font_weight(),
            font_ligatures: false,
            scrollback_lines: default_scrollback_lines(),
            default_username: None,
            ui_theme: default_ui_theme(),
            color_scheme: default_color_scheme(),
            sftp_theme: None,
            settings_theme: None,
            sftp_date_format: default_sftp_date_format(),
            sftp_folders_first: false,
            sftp_col_size: true,
            sftp_col_date: true,
            sftp_col_kind: false,
            sftp_col_permissions: false,
            sftp_prefs_synced: false,
            open_new_tab_in_cwd: true,
            restore_session_on_startup: true,
            highlight_tab_activity: true,
            confirm_before_quit: true,
            confirm_quit_always: false,
            confirm_multiline_paste: true,
            copy_on_select: false,
            host_key_policy: default_host_key_policy(),
            ssh_keepalive_secs: default_ssh_keepalive_secs(),
            vault_auto_lock_mins: default_vault_auto_lock_mins(),
            update_channel: default_update_channel(),
            auto_check_updates: true,
            extended_prefs_synced: false,
            cursor_style: default_cursor_style(),
            updated_at: 0,
        }
    }
}

impl VaultSettings {
    /// Clamp numeric values and strip control characters from synced settings.
    pub fn sanitize(&mut self) {
        if !self.font_size.is_finite() {
            self.font_size = 13.0;
        } else {
            self.font_size = self.font_size.clamp(8.0, 48.0);
        }
        if !self.line_height.is_finite() {
            self.line_height = default_line_height();
        } else {
            self.line_height = self.line_height.clamp(0.8, 2.5);
        }
        self.scrollback_lines = self.scrollback_lines.clamp(100, 100_000);
        if let Some(ref mut t) = self.sftp_theme {
            let clean = t.trim().to_ascii_lowercase();
            if clean.is_empty() || clean.len() > 32 {
                self.sftp_theme = None;
            } else {
                *t = clean;
            }
        }
        if let Some(ref mut t) = self.settings_theme {
            let clean = t.trim().to_ascii_lowercase();
            if clean.is_empty() || clean.len() > 32 {
                self.settings_theme = None;
            } else {
                *t = clean;
            }
        }
        self.sftp_date_format = match self.sftp_date_format.trim().to_ascii_lowercase().as_str() {
            "iso" => "iso".to_string(),
            _ => default_sftp_date_format(),
        };
        self.host_key_policy = match self.host_key_policy.trim().to_ascii_lowercase().as_str() {
            "strict" => "strict".to_string(),
            "tofu" | "" => "tofu".to_string(),
            _ => "strict".to_string(),
        };
        self.update_channel = match self.update_channel.trim().to_ascii_lowercase().as_str() {
            "nightly" => "nightly".to_string(),
            _ => "stable".to_string(),
        };
        if let Some(ref mut user) = self.default_username {
            let clean: String = user
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .take(128)
                .collect();
            if clean.is_empty() {
                self.default_username = None;
            } else {
                *user = clean;
            }
        }
    }
}

impl Zeroize for VaultSettings {
    fn zeroize(&mut self) {
        if let Some(ref mut u) = self.default_username {
            u.zeroize();
        }
        self.default_username = None;
        self.ui_theme.zeroize();
        self.color_scheme.zeroize();
        if let Some(ref mut t) = self.sftp_theme {
            t.zeroize();
        }
        self.sftp_theme = None;
        if let Some(ref mut t) = self.settings_theme {
            t.zeroize();
        }
        self.settings_theme = None;
        self.sftp_date_format.zeroize();
        self.host_key_policy.zeroize();
        self.update_channel.zeroize();
        self.cursor_style.zeroize();
        self.font_weight.zeroize();
    }
}

impl Drop for VaultSettings {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Per-OS encrypted settings profile (`os/macos.fjord`, `os/windows.fjord`, `os/linux.fjord`).
///
/// Keeps OS-specific preferences (keybindings, installed monospace font family, display-appropriate
/// font size, macOS Option/Secure Keyboard flags, and OS biometric unlock preference) backed up and
/// synced between machines on the same OS without ever colliding across different operating systems.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsProfile {
    pub os: String,
    #[serde(default)]
    pub font_family: Option<String>,
    #[serde(default = "default_os_font_size")]
    pub font_size: f32,
    #[serde(default)]
    pub keybindings: BTreeMap<String, String>,
    #[serde(default = "default_os_option_as_alt")]
    pub option_as_alt: String,
    #[serde(default)]
    pub secure_keyboard_entry: bool,
    #[serde(default)]
    pub require_biometric_unlock: bool,
    #[serde(default)]
    pub updated_at: u64,
}

fn default_os_font_size() -> f32 {
    12.5
}

fn default_os_option_as_alt() -> String {
    "smart".to_string()
}

impl OsProfile {
    pub fn for_current_os() -> Self {
        Self {
            os: current_os_id().to_string(),
            font_family: None,
            font_size: default_os_font_size(),
            keybindings: BTreeMap::new(),
            option_as_alt: default_os_option_as_alt(),
            secure_keyboard_entry: false,
            require_biometric_unlock: false,
            updated_at: 0,
        }
    }

    pub fn sanitize(&mut self) {
        self.os = match self.os.trim().to_ascii_lowercase().as_str() {
            "macos" => "macos".to_string(),
            "windows" => "windows".to_string(),
            _ => "linux".to_string(),
        };
        if !self.font_size.is_finite() {
            self.font_size = default_os_font_size();
        } else {
            self.font_size = self.font_size.clamp(8.0, 48.0);
        }
        if let Some(ref mut fam) = self.font_family {
            let clean: String = fam.chars().filter(|c| !c.is_control()).take(128).collect();
            let trimmed = clean.trim().to_string();
            if trimmed.is_empty() {
                self.font_family = None;
            } else {
                *fam = trimmed;
            }
        }
        self.option_as_alt = match self.option_as_alt.trim().to_ascii_lowercase().as_str() {
            "always" => "always".to_string(),
            "never" => "never".to_string(),
            _ => default_os_option_as_alt(),
        };
        if self.keybindings.len() > 64 {
            let keep: BTreeMap<String, String> = self
                .keybindings
                .iter()
                .take(64)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            self.keybindings = keep;
        }
    }
}

impl Zeroize for OsProfile {
    fn zeroize(&mut self) {
        self.os.zeroize();
        if let Some(ref mut f) = self.font_family {
            f.zeroize();
        }
        self.font_family = None;
        self.keybindings.clear();
        self.option_as_alt.zeroize();
    }
}

impl Drop for OsProfile {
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
    pub settings: VaultSettings,
    pub os_profile: Option<OsProfile>,
    pub devices: Vec<DeviceProfile>,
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
        self.settings.zeroize();
    }
}

impl Drop for VaultSnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}
