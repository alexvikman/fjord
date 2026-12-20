//! Native Rust SSH port forwarding (`-L` local and `-R` remote) powered by `russh`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use tracing::{debug, info, warn};

use crate::ssh::{
    RemoteForwardRegistry, RemoteForwardTarget, SshConfig, acquire_pooled_session,
    connect_dedicated_for_remote_forward, runtime, validate_ssh_host,
};

const MAX_CONCURRENT_FORWARD_CONNS: usize = 256;
const FORWARD_START_TIMEOUT: Duration = Duration::from_secs(20);
const FORWARD_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const FORWARD_COPY_BUF_BYTES: usize = 64 * 1024;

/// Returns `true` if `host` refers strictly to the local loopback interface.
pub fn is_loopback_bind_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    is_loopback_bind_host(host)
}

/// Specification for a single local port-forward tunnel (`-L bind_host:bind_port:target_host:target_port`).
#[derive(Debug, Clone)]
pub struct LocalForwardSpec {
    pub id: String,
    pub ssh: SshConfig,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

/// Specification for a single remote port-forward tunnel (`-R remote_bind_host:remote_bind_port:local_target_host:local_target_port`, RFC 4254 §7.2).
#[derive(Debug, Clone)]
pub struct RemoteForwardSpec {
    pub id: String,
    pub ssh: SshConfig,
    /// Loopback bind address on the remote SSH server (defaults to `127.0.0.1`).
    pub remote_bind_host: String,
    /// Listening port on the remote SSH server (`1..=65535`).
    pub remote_bind_port: u16,
    /// Local destination host reachable from Fjord (typically `127.0.0.1`).
    pub local_target_host: String,
    /// Local destination port (`1..=65535`).
    pub local_target_port: u16,
}

struct RunningTunnel {
    cancel_tx: Option<oneshot::Sender<()>>,
    summary: String,
}

/// Manages active SSH port-forwarding tunnels in the background Tokio runtime.
#[derive(Default)]
pub struct PortForwardManager {
    tunnels: Mutex<HashMap<String, RunningTunnel>>,
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if a tunnel with `id` is currently running.
    pub fn is_active(&self, id: &str) -> bool {
        self.tunnels.lock().contains_key(id)
    }

    /// List active tunnel summaries.
    pub fn active_summaries(&self) -> Vec<(String, String)> {
        self.tunnels
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.summary.clone()))
            .collect()
    }

    /// Start a local port forward (`127.0.0.1:bind_port -> target_host:target_port` via SSH).
    pub fn start_local(&self, spec: LocalForwardSpec) -> Result<(), String> {
        if spec.bind_port == 0 || spec.target_port == 0 {
            return Err("Bind port and target port must be non-zero".to_string());
        }
        spec.ssh.validate()?;
        validate_ssh_host(spec.target_host.trim())?;
        if self.tunnels.lock().contains_key(&spec.id) {
            return Ok(());
        }

        let bind_host = if spec.bind_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            spec.bind_host.trim().to_string()
        };
        if !is_loopback_bind_host(&bind_host) {
            return Err(format!(
                "Refusing non-loopback bind address `{bind_host}` (use 127.0.0.1, ::1, or localhost)"
            ));
        }
        let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
            format!("[{bind_host}]:{}", spec.bind_port)
        } else {
            format!("{bind_host}:{}", spec.bind_port)
        };
        let summary = format!(
            "L {}:{} -> {}:{} via {}",
            bind_host,
            spec.bind_port,
            spec.target_host,
            spec.target_port,
            spec.ssh.display_target()
        );

        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

        let target_host = spec.target_host.trim().to_string();
        let target_port = spec.target_port;
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();

        runtime().spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!("Failed to bind {bind_addr}: {err}")));
                    return;
                }
            };

            let mut sink = |_bytes: &[u8]| {};
            let acquired = match acquire_pooled_session(&ssh_cfg, &mut sink).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            let session = Arc::clone(&acquired.handle);

            info!(
                %tunnel_id,
                %bind_addr,
                %target_host,
                target_port,
                multiplexed = acquired.reused,
                "SSH local port forward started"
            );
            let _ = ready_tx.send(Ok(()));

            let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_CONNS));

            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        debug!(%tunnel_id, "stopping local port forward");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, peer)) => {
                                let _ = inbound.set_nodelay(true);
                                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                    warn!(%tunnel_id, "port forward concurrency limit ({MAX_CONCURRENT_FORWARD_CONNS}) reached; dropping connection");
                                    drop(inbound);
                                    continue;
                                };
                                let session = Arc::clone(&session);
                                let target_host = target_host.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    match tokio::time::timeout(
                                        FORWARD_CHANNEL_OPEN_TIMEOUT,
                                        session.channel_open_direct_tcpip(
                                            target_host,
                                            target_port as u32,
                                            peer.ip().to_string(),
                                            peer.port() as u32,
                                        ),
                                    )
                                    .await
                                    {
                                        Ok(Ok(channel)) => {
                                            let mut stream = channel.into_stream();
                                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                                &mut inbound,
                                                &mut stream,
                                                FORWARD_COPY_BUF_BYTES,
                                                FORWARD_COPY_BUF_BYTES,
                                            )
                                            .await;
                                        }
                                        Ok(Err(err)) => {
                                            warn!("direct-tcpip channel failed: {err}");
                                        }
                                        Err(_) => {
                                            warn!("direct-tcpip channel open timed out");
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!("port forward accept error: {err}");
                                break;
                            }
                        }
                    }
                }
            }

            if acquired.handle.is_closed() {
                acquired.mark_broken();
            }
            acquired.release().await;
        });

        // Wait with a bounded timeout for bind + SSH handshake outcome.
        match runtime().block_on(tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx)) {
            Ok(Ok(Ok(()))) => {
                self.tunnels.lock().insert(
                    spec.id,
                    RunningTunnel {
                        cancel_tx: Some(cancel_tx),
                        summary,
                    },
                );
                Ok(())
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("Port forward task exited unexpectedly".to_string()),
            Err(_) => {
                let _ = cancel_tx.send(());
                Err("Timed out starting SSH port forward".to_string())
            }
        }
    }

    /// Start a remote port forward (`-R remote_bind_host:remote_bind_port -> local_target_host:local_target_port`, RFC 4254 §7.2).
    pub fn start_remote(&self, spec: RemoteForwardSpec) -> Result<u16, String> {
        if spec.remote_bind_port == 0 || spec.local_target_port == 0 {
            return Err("Remote bind port and local target port must be non-zero".to_string());
        }
        spec.ssh.validate()?;
        validate_ssh_host(spec.local_target_host.trim())?;
        if self.tunnels.lock().contains_key(&spec.id) {
            return Ok(spec.remote_bind_port);
        }

        let remote_bind_host = if spec.remote_bind_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            spec.remote_bind_host.trim().to_string()
        };
        if !is_loopback_bind_host(&remote_bind_host) {
            return Err(format!(
                "Refusing non-loopback remote bind address `{remote_bind_host}` (use 127.0.0.1, ::1, or localhost)"
            ));
        }

        let local_target_host = spec.local_target_host.trim().to_string();
        let local_target_port = spec.local_target_port;
        let requested_port = spec.remote_bind_port;
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<u16, String>>();

        let remote_bind_for_task = remote_bind_host.clone();
        let local_host_for_task = local_target_host.clone();
        runtime().spawn(async move {
            let registry = Arc::new(RemoteForwardRegistry::new());
            let handle =
                match connect_dedicated_for_remote_forward(&ssh_cfg, Arc::clone(&registry)).await {
                    Ok(h) => h,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };

            let bound_port = match tokio::time::timeout(
                FORWARD_CHANNEL_OPEN_TIMEOUT,
                handle.tcpip_forward(&remote_bind_for_task, requested_port as u32),
            )
            .await
            {
                Ok(Ok(port)) => {
                    if port == 0 {
                        requested_port as u32
                    } else {
                        port
                    }
                }
                Ok(Err(err)) => {
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "", "en")
                        .await;
                    let _ = ready_tx.send(Err(format!(
                        "Remote tcpip-forward {remote_bind_for_task}:{requested_port} failed: {err}"
                    )));
                    return;
                }
                Err(_) => {
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "", "en")
                        .await;
                    let _ = ready_tx.send(Err(
                        "Timed out requesting remote tcpip-forward from SSH server".to_string(),
                    ));
                    return;
                }
            };

            registry.set_target(RemoteForwardTarget {
                bind_address: remote_bind_for_task.clone(),
                bound_port,
                local_host: local_host_for_task.clone(),
                local_port: local_target_port,
            });

            info!(
                %tunnel_id,
                remote_bind = %remote_bind_for_task,
                bound_port,
                local_host = %local_host_for_task,
                local_target_port,
                "SSH remote port forward started"
            );
            let _ = ready_tx.send(Ok(bound_port.min(u16::MAX as u32) as u16));

            // Keep the dedicated SSH session alive until stopped or the server disconnects.
            let mut cancel_rx = cancel_rx;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        debug!(%tunnel_id, "stopping remote port forward");
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        if handle.is_closed() {
                            debug!(%tunnel_id, "remote port forward SSH transport closed");
                            break;
                        }
                    }
                }
            }

            registry.clear();
            let _ = handle
                .cancel_tcpip_forward(&remote_bind_for_task, bound_port)
                .await;
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        });

        match runtime().block_on(tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx)) {
            Ok(Ok(Ok(bound_port))) => {
                let summary = format!(
                    "R {}:{} -> {}:{} via {}",
                    remote_bind_host,
                    bound_port,
                    local_target_host,
                    local_target_port,
                    spec.ssh.display_target()
                );
                self.tunnels.lock().insert(
                    spec.id,
                    RunningTunnel {
                        cancel_tx: Some(cancel_tx),
                        summary,
                    },
                );
                Ok(bound_port)
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("Remote port forward task exited unexpectedly".to_string()),
            Err(_) => {
                let _ = cancel_tx.send(());
                Err("Timed out starting SSH remote port forward".to_string())
            }
        }
    }

    /// Stop an active tunnel by ID.
    pub fn stop(&self, id: &str) {
        if let Some(mut running) = self.tunnels.lock().remove(id)
            && let Some(tx) = running.cancel_tx.take() {
                let _ = tx.send(());
            }
    }

    /// Stop all active tunnels cleanly.
    pub fn stop_all(&self) {
        let mut guard = self.tunnels.lock();
        for (_, mut tunnel) in guard.drain() {
            if let Some(tx) = tunnel.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

impl Drop for PortForwardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_loopback_bind_hosts() {
        assert!(is_loopback_bind_host("127.0.0.1"));
        assert!(is_loopback_bind_host("127.0.1.5"));
        assert!(is_loopback_bind_host("::1"));
        assert!(is_loopback_bind_host("[::1]"));
        assert!(is_loopback_bind_host("localhost"));
        assert!(is_loopback_bind_host("LOCALHOST"));

        assert!(!is_loopback_bind_host("0.0.0.0"));
        assert!(!is_loopback_bind_host("::"));
        assert!(!is_loopback_bind_host("192.168.1.10"));
        assert!(!is_loopback_bind_host("example.com"));
    }

    #[test]
    fn rejects_non_loopback_forward_spec() {
        let mgr = PortForwardManager::new();
        let spec = LocalForwardSpec {
            id: "test".to_string(),
            ssh: SshConfig::parse_target("alice@example.com").unwrap(),
            bind_host: "0.0.0.0".to_string(),
            bind_port: 8080,
            target_host: "127.0.0.1".to_string(),
            target_port: 80,
        };
        let err = mgr.start_local(spec).unwrap_err();
        assert!(err.contains("non-loopback"));

        let remote_spec = RemoteForwardSpec {
            id: "test-remote".to_string(),
            ssh: SshConfig::parse_target("alice@example.com").unwrap(),
            remote_bind_host: "0.0.0.0".to_string(),
            remote_bind_port: 9000,
            local_target_host: "127.0.0.1".to_string(),
            local_target_port: 3000,
        };
        let remote_err = mgr.start_remote(remote_spec).unwrap_err();
        assert!(remote_err.contains("non-loopback"));
    }
}
