//! Cross-platform SSH agent discovery and connection with first-class 1Password support.
//!
//! - **macOS**: Connects directly to 1Password's SSH agent Unix socket
//!   (`~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`) and falls back to
//!   `$SSH_AUTH_SOCK`. Triggers Touch ID natively with no external bridges.
//! - **Windows**: Connects directly to the Windows OpenSSH / 1Password Named Pipe
//!   (`\\.\pipe\openssh-ssh-agent`). Triggers Windows Hello natively with no external tools.

use std::fmt;
use std::path::PathBuf;

use russh::keys::agent::client::{AgentClient, AgentStream};
use tracing::debug;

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

/// Discover all candidate SSH agent endpoints in priority order (1Password first).
pub fn discover_agent_endpoints() -> Vec<AgentEndpoint> {
    let mut endpoints = Vec::new();

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            let op_path = home.join(MACOS_ONEPASSWORD_AGENT_REL_PATH);
            if op_path.exists() {
                endpoints.push(AgentEndpoint {
                    kind: AgentKind::OnePassword,
                    address: op_path.to_string_lossy().into_owned(),
                });
            }
        }

        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            if !sock.is_empty()
                && PathBuf::from(&sock).exists()
                && !endpoints.iter().any(|ep| ep.address == sock)
            {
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
            if op_path.exists() {
                endpoints.push(AgentEndpoint {
                    kind: AgentKind::OnePassword,
                    address: op_path.to_string_lossy().into_owned(),
                });
            }
        }

        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            if !sock.is_empty()
                && PathBuf::from(&sock).exists()
                && !endpoints.iter().any(|ep| ep.address == sock)
            {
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
        }
    }

    endpoints
}

/// Inspect the local environment for an active SSH agent without prompting for biometrics.
pub fn detect_agent_status() -> AgentStatus {
    let endpoints = discover_agent_endpoints();

    #[cfg(target_os = "windows")]
    {
        // On Windows, check whether the named pipe exists right now.
        let pipe_exists = std::fs::metadata(WINDOWS_OPENSSH_AGENT_PIPE).is_ok();
        if pipe_exists {
            return AgentStatus {
                available: true,
                label: "1Password / Windows SSH Agent ready".to_string(),
                detail: Some(WINDOWS_OPENSSH_AGENT_PIPE.to_string()),
            };
        }
        return AgentStatus {
            available: false,
            label: "No SSH agent pipe detected".to_string(),
            detail: Some("Enable SSH Agent in 1Password or start OpenSSH Agent".to_string()),
        };
    }

    #[cfg(not(target_os = "windows"))]
    {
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
        let client = AgentClient::connect_uds(&endpoint.address).await?;
        Ok(client.dynamic())
    }

    #[cfg(windows)]
    {
        let client = AgentClient::connect_named_pipe(&endpoint.address).await?;
        Ok(client.dynamic())
    }
}

#[cfg(unix)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}
