//! Cross-platform SSH agent discovery and connection with first-class 1Password support.
//!
//! - **macOS**: Connects directly to 1Password's SSH agent Unix socket
//!   (`~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`) and falls back to
//!   `$SSH_AUTH_SOCK`. Triggers Touch ID natively with no external bridges.
//! - **Windows**: Connects directly to the Windows OpenSSH / 1Password Named Pipe
//!   (`\\.\pipe\openssh-ssh-agent`). Triggers Windows Hello natively with no external tools.

use std::collections::HashSet;
use std::fmt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::Duration;

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use tracing::debug;
#[cfg(unix)]
use tracing::warn;

/// Dynamic boxed SSH agent client unifying Unix sockets and Windows Named Pipes.
pub type BoxedAgentClient = AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>;

/// Standard Windows Named Pipe used by both 1Password SSH Agent and Windows OpenSSH.
pub const WINDOWS_OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Relative path under `$HOME` for 1Password's macOS SSH agent socket.
pub const MACOS_ONEPASSWORD_AGENT_REL_PATH: &str =
    "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";

/// Kind of discovered SSH agent endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    OnePassword,
    SystemEnv,
    WindowsOpenSshPipe,
}

impl AgentKind {
    pub fn display_name(self) -> &'static str {
        match self {
            AgentKind::OnePassword => "1Password SSH Agent",
            AgentKind::SystemEnv => "SSH Agent ($SSH_AUTH_SOCK)",
            AgentKind::WindowsOpenSshPipe => "1Password / Windows SSH Agent",
        }
    }
}

/// A concrete SSH agent endpoint on the local machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEndpoint {
    pub kind: AgentKind,
    pub address: String,
}

impl fmt::Display for AgentEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind.display_name())
    }
}

/// Summary shown in the UI indicating whether a local SSH agent is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    pub available: bool,
    pub label: String,
    pub detail: Option<String>,
}

/// Public metadata for one SSH identity currently offered by 1Password or another SSH agent.
///
/// Listing public keys via `SSH_AGENTC_REQUEST_IDENTITIES` never requires signing and therefore
/// does not trigger Touch ID or Windows Hello prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKeyInfo {
    pub fingerprint: String,
    pub comment: String,
    pub algorithm: String,
    pub source: String,
}

impl AgentKeyInfo {
    /// Human-friendly primary display name for UI dropdowns (prefers the key's comment/title).
    pub fn display_label(&self) -> String {
        let trimmed = self.comment.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            format!("{} ({})", self.algorithm, self.short_fingerprint())
        }
    }

    /// Shortened SHA-256 fingerprint preview (e.g. `SHA256:abc123def4…`).
    pub fn short_fingerprint(&self) -> String {
        let chars: Vec<char> = self.fingerprint.chars().collect();
        if chars.len() > 20 {
            let prefix: String = chars[..19].iter().collect();
            format!("{prefix}…")
        } else {
            self.fingerprint.clone()
        }
    }
}

/// Compute the canonical `SHA256:...` fingerprint for an SSH agent identity (key or certificate).
pub fn agent_identity_fingerprint(identity: &AgentIdentity) -> String {
    match identity {
        AgentIdentity::PublicKey { key, .. } => {
            key.fingerprint(russh::keys::HashAlg::Sha256).to_string()
        }
        AgentIdentity::Certificate { certificate, .. } => {
            russh::keys::PublicKey::from(certificate.public_key().clone())
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string()
        }
    }
}

/// Synchronously query all discovered local SSH agents (1Password first) and return deduplicated
/// public key metadata. Safe to invoke on a background worker thread.
pub fn list_agent_keys_blocking() -> Result<Vec<AgentKeyInfo>, String> {
    crate::ssh::runtime().block_on(list_agent_keys())
}

/// Query all discovered local SSH agents (1Password first) and return deduplicated public keys.
pub async fn list_agent_keys() -> Result<Vec<AgentKeyInfo>, String> {
    let endpoints = discover_agent_endpoints();
    if endpoints.is_empty() {
        return Err("No SSH agent detected".to_string());
    }

    let mut keys = Vec::new();
    let mut seen_fps = HashSet::new();
    let mut any_connected = false;
    let mut last_err = None;

    for endpoint in &endpoints {
        let connect_res = tokio::time::timeout(
            Duration::from_millis(2500),
            connect_agent(endpoint),
        )
        .await;
        let mut client = match connect_res {
            Ok(Ok(client)) => {
                any_connected = true;
                client
            }
            Ok(Err(err)) => {
                last_err = Some(format!("{endpoint}: {err}"));
                continue;
            }
            Err(_) => {
                last_err = Some(format!("{endpoint}: timed out"));
                continue;
            }
        };

        let ids_res = tokio::time::timeout(
            Duration::from_millis(2500),
            client.request_identities(),
        )
        .await;
        let identities = match ids_res {
            Ok(Ok(ids)) => ids,
            Ok(Err(err)) => {
                last_err = Some(format!("{endpoint}: {err}"));
                continue;
            }
            Err(_) => {
                last_err = Some(format!("{endpoint}: listing keys timed out"));
                continue;
            }
        };

        for identity in identities {
            let fingerprint = agent_identity_fingerprint(&identity);
            if !seen_fps.insert(fingerprint.clone()) {
                continue;
            }
            let (raw_comment, algorithm) = match identity {
                AgentIdentity::PublicKey { key, comment } => {
                    (comment, key.algorithm().as_str().to_string())
                }
                AgentIdentity::Certificate {
                    certificate,
                    comment,
                } => (comment, format!("{} (cert)", certificate.algorithm().as_str())),
            };
            let clean_comment: String = crate::ssh::sanitize_terminal_text(&raw_comment)
                .trim()
                .chars()
                .take(128)
                .collect();
            keys.push(AgentKeyInfo {
                fingerprint,
                comment: clean_comment,
                algorithm,
                source: endpoint.kind.display_name().to_string(),
            });
        }
    }

    if !any_connected && keys.is_empty() {
        return Err(last_err.unwrap_or_else(|| "Could not connect to SSH agent".to_string()));
    }
    Ok(keys)
}

/// Discover all candidate SSH agent endpoints in priority order (1Password first).
pub fn discover_agent_endpoints() -> Vec<AgentEndpoint> {
    let mut endpoints = Vec::new();

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            let op_path = home.join(MACOS_ONEPASSWORD_AGENT_REL_PATH);
            if verify_unix_agent_socket(&op_path).is_ok() {
                endpoints.push(AgentEndpoint {
                    kind: AgentKind::OnePassword,
                    address: op_path.to_string_lossy().into_owned(),
                });
            }
        }

        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK")
            && !sock.is_empty()
            && !endpoints.iter().any(|ep| ep.address == sock)
        {
            match verify_unix_agent_socket(Path::new(&sock)) {
                Ok(_) => {
                    let kind = if sock.contains("1password") {
                        AgentKind::OnePassword
                    } else {
                        AgentKind::SystemEnv
                    };
                    endpoints.push(AgentEndpoint {
                        kind,
                        address: sock,
                    });
                }
                Err(reason) => {
                    warn!(%sock, "ignoring untrusted SSH_AUTH_SOCK: {reason}");
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        endpoints.push(AgentEndpoint {
            kind: AgentKind::WindowsOpenSshPipe,
            address: WINDOWS_OPENSSH_AGENT_PIPE.to_string(),
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(home) = home_dir() {
            let op_path = home.join(".1password/agent.sock");
            if verify_unix_agent_socket(&op_path).is_ok() {
                endpoints.push(AgentEndpoint {
                    kind: AgentKind::OnePassword,
                    address: op_path.to_string_lossy().into_owned(),
                });
            }
        }

        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK")
            && !sock.is_empty()
            && !endpoints.iter().any(|ep| ep.address == sock)
        {
            match verify_unix_agent_socket(Path::new(&sock)) {
                Ok(_) => {
                    let kind = if sock.contains("1password") {
                        AgentKind::OnePassword
                    } else {
                        AgentKind::SystemEnv
                    };
                    endpoints.push(AgentEndpoint {
                        kind,
                        address: sock,
                    });
                }
                Err(reason) => {
                    warn!(%sock, "ignoring untrusted SSH_AUTH_SOCK: {reason}");
                }
            }
        }
    }

    endpoints
}

/// Inspect the local environment for an active SSH agent without prompting for biometrics.
pub fn detect_agent_status() -> AgentStatus {
    #[cfg(target_os = "windows")]
    {
        // On Windows, check whether the named pipe exists right now.
        let pipe_exists = std::fs::metadata(WINDOWS_OPENSSH_AGENT_PIPE).is_ok();
        if pipe_exists {
            AgentStatus {
                available: true,
                label: "1Password / Windows SSH Agent ready".to_string(),
                detail: Some(WINDOWS_OPENSSH_AGENT_PIPE.to_string()),
            }
        } else {
            AgentStatus {
                available: false,
                label: "No SSH agent pipe detected".to_string(),
                detail: Some("Enable SSH Agent in 1Password or start OpenSSH Agent".to_string()),
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let endpoints = discover_agent_endpoints();
        if let Some(primary) = endpoints.first() {
            let label = match primary.kind {
                AgentKind::OnePassword => "1Password SSH Agent ready".to_string(),
                AgentKind::SystemEnv => "SSH Agent ready".to_string(),
                AgentKind::WindowsOpenSshPipe => "SSH Agent ready".to_string(),
            };
            AgentStatus {
                available: true,
                label,
                detail: Some(primary.address.clone()),
            }
        } else {
            AgentStatus {
                available: false,
                label: "No SSH agent detected".to_string(),
                detail: Some("Enable 1Password SSH Agent or set SSH_AUTH_SOCK".to_string()),
            }
        }
    }
}

/// Connect to a specific discovered SSH agent endpoint.
pub async fn connect_agent(endpoint: &AgentEndpoint) -> Result<BoxedAgentClient, russh::keys::Error> {
    debug!(kind = ?endpoint.kind, address = %endpoint.address, "connecting to SSH agent");

    #[cfg(unix)]
    {
        let stream = connect_verified_unix_stream(Path::new(&endpoint.address))
            .await
            .map_err(|reason| {
                russh::keys::Error::IO(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                ))
            })?;
        let client = AgentClient::connect(stream);
        Ok(client.dynamic())
    }

    #[cfg(windows)]
    {
        let pipe = connect_verified_named_pipe(&endpoint.address)
            .await
            .map_err(russh::keys::Error::IO)?;
        let client = AgentClient::connect(pipe);
        Ok(client.dynamic())
    }
}

/// Raw bidirectional stream connected to the local SSH agent (used for opt-in `ForwardAgent`).
pub trait RawAgentStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> RawAgentStream for T {}

/// Open a raw stream to the first available local SSH agent endpoint for `auth-agent@openssh.com` forwarding.
pub async fn connect_raw_agent_stream() -> Result<Box<dyn RawAgentStream>, String> {
    let endpoints = discover_agent_endpoints();
    let mut last_err = "No local SSH agent found".to_string();
    for endpoint in endpoints {
        #[cfg(unix)]
        {
            match connect_verified_unix_stream(Path::new(&endpoint.address)).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(err) => last_err = err,
            }
        }
        #[cfg(windows)]
        {
            match connect_verified_named_pipe(&endpoint.address).await {
                Ok(pipe) => return Ok(Box::new(pipe)),
                Err(err) => last_err = err.to_string(),
            }
        }
    }
    Err(last_err)
}

#[cfg(unix)]
pub(crate) fn current_user_uid() -> Result<u32, String> {
    static CACHED_UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            let uid = meta.uid();
            let _ = CACHED_UID.set(uid);
            return Ok(uid);
        }
    }
    // Derive the effective UID directly from the kernel via an anonymous local Unix socket pair
    // (immune to `$HOME` tampering and compatible with `#![forbid(unsafe_code)]`).
    let _rt_guard = if tokio::runtime::Handle::try_current().is_ok() {
        None
    } else {
        Some(crate::ssh::runtime().enter())
    };
    let (a, _b) = tokio::net::UnixStream::pair()
        .map_err(|err| format!("unable to create socket pair for UID verification: {err}"))?;
    let cred = a
        .peer_cred()
        .map_err(|err| format!("unable to query process UID from kernel: {err}"))?;
    let uid = cred.uid();
    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

#[cfg(unix)]
async fn connect_verified_unix_stream(path: &Path) -> Result<tokio::net::UnixStream, String> {
    let expected_uid = verify_unix_agent_socket(path)?;
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::UnixStream::connect(path),
    )
    .await
    .map_err(|_| "SSH agent socket connect timed out".to_string())?
    .map_err(|err| format!("failed to connect to SSH agent socket: {err}"))?;

    let cred = stream
        .peer_cred()
        .map_err(|err| format!("failed to verify SSH agent peer credentials: {err}"))?;
    if cred.uid() != expected_uid {
        return Err(format!(
            "refusing SSH agent peer uid {} (expected {})",
            cred.uid(),
            expected_uid
        ));
    }
    Ok(stream)
}

#[cfg(windows)]
async fn connect_verified_named_pipe(
    address: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    // Win32 SECURITY_SQOS_PRESENT (0x00100000) | SECURITY_IDENTIFICATION (0x00010000):
    // prevents a rogue local pipe squatter from impersonating Fjord's security token.
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const ERROR_PIPE_BUSY: i32 = 231;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let mut opts = tokio::net::windows::named_pipe::ClientOptions::new();
        opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);
        match opts.open(address) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "SSH agent named pipe remained busy",
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Verify that a Unix SSH agent path is a real Unix domain socket (not a symlink or file)
/// owned by the current user, and either the socket itself or its parent directory restricts
/// group/other access (`0o077 == 0`, accommodating macOS launchd `0666` sockets in `0700` dirs).
#[cfg(unix)]
pub(crate) fn verify_unix_agent_socket(path: &Path) -> Result<u32, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::Component;

    if !path.is_absolute() {
        return Err("refusing relative SSH agent socket path".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("refusing SSH agent socket path containing '.' or '..'".to_string());
    }

    let expected_uid = current_user_uid()?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("unable to inspect socket path: {err}"))?;
    if !meta.file_type().is_socket() {
        return Err("path is not a Unix domain socket (or is a symlink)".to_string());
    }
    if meta.uid() != expected_uid {
        return Err(format!(
            "socket owner uid {} does not match current user uid {}",
            meta.uid(),
            expected_uid
        ));
    }
    let socket_private = (meta.mode() & 0o077) == 0;
    if !socket_private {
        let parent_private = path
            .parent()
            .and_then(|p| std::fs::symlink_metadata(p).ok())
            .is_some_and(|pm| {
                !pm.file_type().is_symlink()
                    && pm.file_type().is_dir()
                    && pm.uid() == expected_uid
                    && (pm.mode() & 0o077) == 0
            });
        if !parent_private {
            return Err(
                "refusing world/group-accessible SSH agent socket in non-private directory"
                    .to_string(),
            );
        }
    }
    Ok(expected_uid)
}

#[cfg(unix)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_socket_and_symlink_agent_paths() {
        let dir = std::env::temp_dir().join(format!("fjord-agent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("not-a-socket");
        std::fs::write(&file, b"hello").unwrap();
        assert!(verify_unix_agent_socket(&file).is_err());

        let link = dir.join("symlink-agent");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(verify_unix_agent_socket(&link).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
