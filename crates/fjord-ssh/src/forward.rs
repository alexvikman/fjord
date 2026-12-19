//! Native Rust SSH port forwarding (`-L` local and `-R` remote) powered by `russh`.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::ssh::{SshConfig, connect_and_authenticate, runtime};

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
        if spec.target_host.trim().is_empty() {
            return Err("Target host cannot be empty".to_string());
        }
        if self.tunnels.lock().contains_key(&spec.id) {
            return Ok(());
        }

        let bind_host = if spec.bind_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            spec.bind_host.trim().to_string()
        };
        let bind_addr = format!("{bind_host}:{}", spec.bind_port);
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

        let target_host = spec.target_host.clone();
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

            let session = match connect_and_authenticate(&ssh_cfg).await {
                Ok(s) => Arc::new(s),
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };

            info!(%tunnel_id, %bind_addr, %target_host, target_port, "SSH local port forward started");
            let _ = ready_tx.send(Ok(()));

            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        debug!(%tunnel_id, "stopping local port forward");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, peer)) => {
                                let session = Arc::clone(&session);
                                let target_host = target_host.clone();
                                tokio::spawn(async move {
                                    match session
                                        .channel_open_direct_tcpip(
                                            target_host,
                                            target_port as u32,
                                            peer.ip().to_string(),
                                            peer.port() as u32,
                                        )
                                        .await
                                    {
                                        Ok(channel) => {
                                            let mut stream = channel.into_stream();
                                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut stream).await;
                                        }
                                        Err(err) => {
                                            warn!("direct-tcpip channel failed: {err}");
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

            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        });

        // Wait briefly for bind + SSH handshake outcome.
        match runtime().block_on(ready_rx) {
            Ok(Ok(())) => {
                self.tunnels.lock().insert(
                    spec.id,
                    RunningTunnel {
                        cancel_tx: Some(cancel_tx),
                        summary,
                    },
                );
                Ok(())
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err("Port forward task exited unexpectedly".to_string()),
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
