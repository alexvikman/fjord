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

fn default_loopback_bind() -> String {
    "127.0.0.1".to_string()
}

/// Per-host SSH port-forwarding rule stored inside `HostProfile` and auto-started on connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPortForward {
    pub direction: ForwardDirection,
    #[serde(default = "default_loopback_bind")]
    pub bind_host: String,
    pub bind_port: u16,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
}

impl Zeroize for HostPortForward {
    fn zeroize(&mut self) {
        self.bind_host.zeroize();
        self.bind_port.zeroize();
        self.target_host.zeroize();
        self.target_port.zeroize();
    }
}

fn is_loopback_host_str(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_valid_forward_target_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.starts_with('-') {
        return false;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn parse_host_port_parts(spec: &str) -> Result<Vec<&str>, String> {
    // Split on `:` while preserving bracketed IPv6 literals such as `[::1]`.
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_brackets = false;
    for (idx, ch) in spec.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => {
                parts.push(&spec[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_brackets {
        return Err("Unclosed '[' in port forward specification".to_string());
    }
    parts.push(&spec[start..]);
    Ok(parts)
}

/// Parse compact comma/semicolon/newline-separated per-host port forwards:
/// - `L 5432:127.0.0.1:5432` or `L 127.0.0.1:5432:db.internal:5432`
/// - `R 8080:127.0.0.1:3000` or `R 127.0.0.1:8080:127.0.0.1:3000`
/// - `D 1080` or `D 127.0.0.1:1080`
pub fn parse_host_port_forwards(raw: &str) -> Result<Vec<HostPortForward>, String> {
    const MAX_HOST_FORWARDS: usize = 16;
    let mut out = Vec::new();
    for entry in raw.split([',', ';', '\n']) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_HOST_FORWARDS {
            return Err(format!(
                "At most {MAX_HOST_FORWARDS} saved port forwards are allowed per host"
            ));
        }
        let mut tokens = trimmed.split_whitespace();
        let kind_tok = tokens
            .next()
            .ok_or_else(|| "Empty port forward entry".to_string())?;
        let spec_tok = tokens.next().ok_or_else(|| {
            format!(
                "Invalid port forward `{trimmed}` (expected e.g. `L 5432:127.0.0.1:5432` or `D 1080`)"
            )
        })?;
        if tokens.next().is_some() {
            return Err(format!("Unexpected extra token in port forward `{trimmed}`"));
        }
        let direction = match kind_tok.to_ascii_uppercase().as_str() {
            "L" | "-L" | "LOCAL" => ForwardDirection::Local,
            "R" | "-R" | "REMOTE" => ForwardDirection::Remote,
            "D" | "-D" | "DYNAMIC" | "SOCKS" | "SOCKS5" => ForwardDirection::Dynamic,
            _ => {
                return Err(format!(
                    "Unknown forward type `{kind_tok}` (use L, R, or D)"
                ));
            }
        };
        let parts = parse_host_port_parts(spec_tok)?;
        let parse_port = |p: &str| -> Result<u16, String> {
            let port: u16 = p
                .trim()
                .parse()
                .map_err(|_| format!("Invalid port `{p}` in `{trimmed}`"))?;
            if port == 0 {
                return Err(format!("Port must be 1..=65535 in `{trimmed}`"));
            }
            Ok(port)
        };
        let strip_brackets = |h: &str| -> String {
            h.trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h.trim())
                .to_string()
        };

        let rule = match direction {
            ForwardDirection::Dynamic => match parts.as_slice() {
                [port_s] => HostPortForward {
                    direction,
                    bind_host: "127.0.0.1".to_string(),
                    bind_port: parse_port(port_s)?,
                    target_host: String::new(),
                    target_port: 0,
                },
                [bind_h, port_s] => {
                    let bh = strip_brackets(bind_h);
                    if !is_loopback_host_str(&bh) {
                        return Err(format!(
                            "Bind host `{bh}` must be loopback (127.0.0.1, ::1, or localhost)"
                        ));
                    }
                    HostPortForward {
                        direction,
                        bind_host: bh,
                        bind_port: parse_port(port_s)?,
                        target_host: String::new(),
                        target_port: 0,
                    }
                }
                _ => {
                    return Err(format!(
                        "Dynamic forward `{trimmed}` must be `D <port>` or `D <bind_host>:<port>`"
                    ));
                }
            },
            ForwardDirection::Local | ForwardDirection::Remote => match parts.as_slice() {
                [bind_p, target_h, target_p] => {
                    let th = strip_brackets(target_h);
                    if !is_valid_forward_target_host(&th) {
                        return Err(format!("Invalid target host `{th}` in `{trimmed}`"));
                    }
                    HostPortForward {
                        direction,
                        bind_host: "127.0.0.1".to_string(),
                        bind_port: parse_port(bind_p)?,
                        target_host: th,
                        target_port: parse_port(target_p)?,
                    }
                }
                [bind_h, bind_p, target_h, target_p] => {
                    let bh = strip_brackets(bind_h);
                    if !is_loopback_host_str(&bh) {
                        return Err(format!(
                            "Bind host `{bh}` must be loopback (127.0.0.1, ::1, or localhost)"
                        ));
                    }
                    let th = strip_brackets(target_h);
                    if !is_valid_forward_target_host(&th) {
                        return Err(format!("Invalid target host `{th}` in `{trimmed}`"));
                    }
                    HostPortForward {
                        direction,
                        bind_host: bh,
                        bind_port: parse_port(bind_p)?,
                        target_host: th,
                        target_port: parse_port(target_p)?,
                    }
                }
                _ => {
                    return Err(format!(
                        "Forward `{trimmed}` must be `<L|R> [bind_host:]<bind_port>:<target_host>:<target_port>`"
                    ));
                }
            },
        };
        out.push(rule);
    }
    Ok(out)
}

/// Format saved per-host port forwards into the compact comma-separated editor string.
pub fn format_host_port_forwards(forwards: &[HostPortForward]) -> String {
    let fmt_host = |h: &str| -> String {
        if h.contains(':') && !h.starts_with('[') {
            format!("[{h}]")
        } else {
            h.to_string()
        }
    };
    forwards
        .iter()
        .map(|f| {
            let default_bind = f.bind_host.is_empty() || f.bind_host == "127.0.0.1";
            match f.direction {
                ForwardDirection::Dynamic => {
                    if default_bind {
                        format!("D {}", f.bind_port)
                    } else {
                        format!("D {}:{}", fmt_host(&f.bind_host), f.bind_port)
                    }
                }
                ForwardDirection::Local | ForwardDirection::Remote => {
                    let tag = if f.direction == ForwardDirection::Local {
                        "L"
                    } else {
                        "R"
                    };
                    if default_bind {
                        format!(
                            "{tag} {}:{}:{}",
                            f.bind_port,
                            fmt_host(&f.target_host),
                            f.target_port
                        )
                    } else {
                        format!(
                            "{tag} {}:{}:{}:{}",
                            fmt_host(&f.bind_host),
                            f.bind_port,
                            fmt_host(&f.target_host),
                            f.target_port
                        )
                    }
                }
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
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
    /// Optional UUID of an encrypted SSH key stored in this vault (`keys/<id>.fjord`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_key_id: Option<Uuid>,
    /// Optional outbound HTTP CONNECT or SOCKS5 proxy URL (`http://...` or `socks5://...`),
    /// stored encrypted inside `hosts/<id>.fjord`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Optional RFC 4254 §6.4 SSH environment variables (`SetEnv`) sent when opening the shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_vars: Vec<(String, String)>,
    /// Optional saved port-forwarding rules auto-started when connecting to this host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwards: Vec<HostPortForward>,
    /// Optional remote command executed with a PTY instead of the default login shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_command: Option<String>,
    /// Connect in tunnel-only mode (`-N`, no remote shell or command).
    #[serde(default)]
    pub tunnel_only: bool,
    /// Optional per-host terminal color scheme override (falls back to app default when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_scheme: Option<String>,
    /// Automatically record terminal output to a private local session log file on connect.
    #[serde(default)]
    pub auto_log_session: bool,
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
            vault_key_id: None,
            proxy: None,
            env_vars: Vec::new(),
            port_forwards: Vec::new(),
            startup_command: None,
            tunnel_only: false,
            color_scheme: None,
            auto_log_session: false,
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
            .field("port_forward_count", &self.port_forwards.len())
            .field(
                "has_startup_command",
                &self
                    .startup_command
                    .as_deref()
                    .is_some_and(|c| !c.trim().is_empty()),
            )
            .field("tunnel_only", &self.tunnel_only)
            .field("auto_log_session", &self.auto_log_session)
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
        for fwd in &mut self.port_forwards {
            fwd.zeroize();
        }
        self.port_forwards.clear();
        if let Some(ref mut cmd) = self.startup_command {
            cmd.zeroize();
        }
        self.startup_command = None;
        self.tunnel_only = false;
        if let Some(ref mut scheme) = self.color_scheme {
            scheme.zeroize();
        }
        self.color_scheme = None;
        self.auto_log_session = false;
        if let Some(fp) = &mut self.ssh_key_fingerprint {
            fp.zeroize();
        }
        if let Some(lbl) = &mut self.ssh_key_label {
            lbl.zeroize();
        }
        self.vault_key_id = None;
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

/// Encrypted SSH keypair stored as its own file (`keys/<id>.fjord`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyRecord {
    pub id: Uuid,
    pub name: String,
    /// Human-readable algorithm label (e.g. `"Ed25519"`, `"ECDSA"`, `"RSA"`).
    pub algorithm: String,
    /// Canonical single-line OpenSSH public key (`ssh-ed25519 AAAA... comment`).
    pub public_key: String,
    /// OpenSSH private key PEM stored AEAD-encrypted inside `keys/<id>.fjord` and zeroized on drop.
    pub private_key_pem: String,
    /// Canonical SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl SshKeyRecord {
    pub fn new(
        name: impl Into<String>,
        algorithm: impl Into<String>,
        public_key: impl Into<String>,
        private_key_pem: impl Into<String>,
        fingerprint: impl Into<String>,
        comment: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            algorithm: algorithm.into(),
            public_key: public_key.into(),
            private_key_pem: private_key_pem.into(),
            fingerprint: fingerprint.into(),
            comment: comment.into(),
            updated_at: now_millis(),
            deleted: false,
        }
    }

    /// Shortened SHA-256 fingerprint preview (e.g. `SHA256:abc123def4…`).
    pub fn short_fingerprint(&self) -> String {
        let chars: Vec<char> = self.fingerprint.chars().collect();
        if chars.len() > 22 {
            format!("{}…", chars[..21].iter().collect::<String>())
        } else {
            self.fingerprint.clone()
        }
    }
}

impl fmt::Debug for SshKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("private_key_pem", &"[REDACTED]")
            .field("deleted", &self.deleted)
            .finish()
    }
}

impl Zeroize for SshKeyRecord {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.algorithm.zeroize();
        self.public_key.zeroize();
        self.private_key_pem.zeroize();
        self.fingerprint.zeroize();
        self.comment.zeroize();
    }
}

impl Drop for SshKeyRecord {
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
    pub ssh_keys: Vec<SshKeyRecord>,
}

impl VaultSnapshot {
    /// Return a copy omitting all host profiles (and saved SSH passwords) while keeping
    /// snippets, forwards, devices, and SSH keys for surfaces such as Tools / Key Manager.
    pub fn without_hosts(&self) -> Self {
        Self {
            hosts: Vec::new(),
            groups: self.groups.clone(),
            snippets: self.snippets.clone(),
            forwards: self.forwards.clone(),
            devices: self.devices.clone(),
            ssh_keys: self.ssh_keys.clone(),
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
            .field("ssh_keys_count", &self.ssh_keys.len())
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
        for k in &mut self.ssh_keys {
            k.zeroize();
        }
        self.ssh_keys.clear();
    }
}

impl Drop for VaultSnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}
