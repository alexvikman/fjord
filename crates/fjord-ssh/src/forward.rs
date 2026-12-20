//! Native Rust SSH port forwarding (`-L` local, `-R` remote, and `-D` RFC 1928 SOCKS5 dynamic) powered by `russh`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tracing::{debug, info, warn};

use crate::ssh::{
    RemoteForwardRegistry, RemoteForwardTarget, SshConfig, acquire_pooled_session,
    connect_dedicated_for_remote_forward, runtime, validate_ssh_host,
};

const MAX_CONCURRENT_FORWARD_CONNS: usize = 256;
const FORWARD_START_TIMEOUT: Duration = Duration::from_secs(20);
const FORWARD_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const FORWARD_COPY_BUF_BYTES: usize = 64 * 1024;

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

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

/// Specification for a dynamic SOCKS5 proxy tunnel (`-D bind_host:bind_port`, RFC 1928).
#[derive(Debug, Clone)]
pub struct DynamicForwardSpec {
    pub id: String,
    pub ssh: SshConfig,
    /// Local loopback bind address (defaults to `127.0.0.1`).
    pub bind_host: String,
    /// Local SOCKS5 listening port (`1..=65535`).
    pub bind_port: u16,
}

struct RunningTunnel {
    cancel_tx: watch::Sender<bool>,
    summary: String,
}

/// Manages active SSH port-forwarding tunnels in the background Tokio runtime.
#[derive(Default)]
pub struct PortForwardManager {
    tunnels: Arc<Mutex<HashMap<String, RunningTunnel>>>,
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

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

        let target_host = spec.target_host.trim().to_string();
        let target_port = spec.target_port;
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();
        let tunnels_map = Arc::clone(&self.tunnels);

        runtime().spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!("Failed to bind {bind_addr}: {err}")));
                    return;
                }
            };
            if listener
                .local_addr()
                .ok()
                .is_none_or(|addr| !addr.ip().is_loopback())
            {
                let _ = ready_tx.send(Err(format!(
                    "Refusing non-loopback bound address for {bind_addr}"
                )));
                return;
            }

            let mut sink = |_bytes: &[u8]| {};
            let acquired = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    return;
                }
                res = acquire_pooled_session(&ssh_cfg, &mut sink) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        drop(ssh_cfg);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };
            // Drop SSH credentials immediately once the transport session is acquired.
            drop(ssh_cfg);
            let session = Arc::clone(&acquired.handle);

            info!(
                %tunnel_id,
                %bind_addr,
                %target_host,
                target_port,
                multiplexed = acquired.reused,
                "SSH local port forward started"
            );
            if ready_tx.send(Ok(())).is_err() {
                acquired.release().await;
                return;
            }

            let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_CONNS));
            let stream_cancel_proto = cancel_rx.clone();

            loop {
                tokio::select! {
                    _ = wait_cancelled(&mut cancel_rx) => {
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
                                let mut stream_cancel = stream_cancel_proto.clone();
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
                                            tokio::select! {
                                                _ = wait_cancelled(&mut stream_cancel) => {}
                                                _ = tokio::io::copy_bidirectional_with_sizes(
                                                    &mut inbound,
                                                    &mut stream,
                                                    FORWARD_COPY_BUF_BYTES,
                                                    FORWARD_COPY_BUF_BYTES,
                                                ) => {}
                                            }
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

            tunnels_map.lock().remove(&tunnel_id);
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
                    RunningTunnel { cancel_tx, summary },
                );
                Ok(())
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("Port forward task exited unexpectedly".to_string()),
            Err(_) => {
                let _ = cancel_tx.send(true);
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

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<u16, String>>();

        let remote_bind_for_task = remote_bind_host.clone();
        let local_host_for_task = local_target_host.clone();
        let tunnels_map = Arc::clone(&self.tunnels);
        runtime().spawn(async move {
            // Pin local destination IP once at startup to eliminate per-connection DNS rebinding.
            let pinned_local_host = match tokio::net::lookup_host((
                local_host_for_task.as_str(),
                local_target_port,
            ))
            .await
            .ok()
            .and_then(|mut addrs| addrs.next())
            {
                Some(addr) => addr.ip().to_string(),
                None => {
                    drop(ssh_cfg);
                    let _ = ready_tx.send(Err(format!(
                        "Could not resolve local target host `{local_host_for_task}`"
                    )));
                    return;
                }
            };

            let registry = Arc::new(RemoteForwardRegistry::new());
            let handle = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    return;
                }
                res = connect_dedicated_for_remote_forward(&ssh_cfg, Arc::clone(&registry)) => match res {
                    Ok(h) => h,
                    Err(err) => {
                        drop(ssh_cfg);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };
            drop(ssh_cfg);

            let bound_port = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                    return;
                }
                res = tokio::time::timeout(
                    FORWARD_CHANNEL_OPEN_TIMEOUT,
                    handle.tcpip_forward(&remote_bind_for_task, requested_port as u32),
                ) => match res {
                    Ok(Ok(port)) => {
                        let resolved = if port == 0 {
                            requested_port as u32
                        } else {
                            port
                        };
                        if resolved == 0 || resolved > u16::MAX as u32 {
                            let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                            let _ = ready_tx.send(Err(format!(
                                "SSH server returned invalid remote forward port {resolved}"
                            )));
                            return;
                        }
                        resolved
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
                }
            };

            registry.set_target(RemoteForwardTarget {
                bind_address: remote_bind_for_task.clone(),
                bound_port,
                local_host: pinned_local_host,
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
            if ready_tx.send(Ok(bound_port as u16)).is_err() {
                registry.clear();
                let _ = handle
                    .cancel_tcpip_forward(&remote_bind_for_task, bound_port)
                    .await;
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
                return;
            }

            // Keep the dedicated SSH session alive until stopped or the server disconnects.
            loop {
                tokio::select! {
                    _ = wait_cancelled(&mut cancel_rx) => {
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

            tunnels_map.lock().remove(&tunnel_id);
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
                    RunningTunnel { cancel_tx, summary },
                );
                Ok(bound_port)
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("Remote port forward task exited unexpectedly".to_string()),
            Err(_) => {
                let _ = cancel_tx.send(true);
                Err("Timed out starting SSH remote port forward".to_string())
            }
        }
    }

    /// Start a local RFC 1928 SOCKS5 dynamic port forward (`-D bind_host:bind_port` via SSH).
    pub fn start_dynamic(&self, spec: DynamicForwardSpec) -> Result<(), String> {
        if spec.bind_port == 0 {
            return Err("SOCKS5 bind port must be non-zero".to_string());
        }
        spec.ssh.validate()?;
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
                "Refusing non-loopback SOCKS5 bind address `{bind_host}` (use 127.0.0.1, ::1, or localhost)"
            ));
        }
        let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
            format!("[{bind_host}]:{}", spec.bind_port)
        } else {
            format!("{bind_host}:{}", spec.bind_port)
        };
        let summary = format!(
            "D {}:{} (SOCKS5) via {}",
            bind_host,
            spec.bind_port,
            spec.ssh.display_target()
        );

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();
        let tunnels_map = Arc::clone(&self.tunnels);

        runtime().spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    drop(ssh_cfg);
                    let _ = ready_tx.send(Err(format!("Failed to bind {bind_addr}: {err}")));
                    return;
                }
            };
            if listener
                .local_addr()
                .ok()
                .is_none_or(|addr| !addr.ip().is_loopback())
            {
                drop(ssh_cfg);
                let _ = ready_tx.send(Err(format!(
                    "Refusing non-loopback bound address for {bind_addr}"
                )));
                return;
            }

            let mut sink = |_bytes: &[u8]| {};
            let acquired = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    return;
                }
                res = acquire_pooled_session(&ssh_cfg, &mut sink) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        drop(ssh_cfg);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };
            drop(ssh_cfg);
            let session = Arc::clone(&acquired.handle);

            info!(
                %tunnel_id,
                %bind_addr,
                multiplexed = acquired.reused,
                "SSH dynamic SOCKS5 proxy started"
            );
            if ready_tx.send(Ok(())).is_err() {
                acquired.release().await;
                return;
            }

            let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_CONNS));
            let stream_cancel_proto = cancel_rx.clone();

            loop {
                tokio::select! {
                    _ = wait_cancelled(&mut cancel_rx) => {
                        debug!(%tunnel_id, "stopping dynamic SOCKS5 proxy");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((inbound, peer)) => {
                                let _ = inbound.set_nodelay(true);
                                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                    warn!(%tunnel_id, "SOCKS5 concurrency limit ({MAX_CONCURRENT_FORWARD_CONNS}) reached; dropping connection");
                                    drop(inbound);
                                    continue;
                                };
                                let session = Arc::clone(&session);
                                let stream_cancel = stream_cancel_proto.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    handle_socks5_connection(inbound, peer, session, stream_cancel)
                                        .await;
                                });
                            }
                            Err(err) => {
                                warn!("SOCKS5 accept error: {err}");
                                break;
                            }
                        }
                    }
                }
            }

            tunnels_map.lock().remove(&tunnel_id);
            if acquired.handle.is_closed() {
                acquired.mark_broken();
            }
            acquired.release().await;
        });

        match runtime().block_on(tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx)) {
            Ok(Ok(Ok(()))) => {
                self.tunnels.lock().insert(
                    spec.id,
                    RunningTunnel { cancel_tx, summary },
                );
                Ok(())
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("Dynamic SOCKS5 task exited unexpectedly".to_string()),
            Err(_) => {
                let _ = cancel_tx.send(true);
                Err("Timed out starting SSH dynamic SOCKS5 proxy".to_string())
            }
        }
    }

    /// Stop an active tunnel by ID (also cancelling all in-flight forwarded streams).
    pub fn stop(&self, id: &str) {
        if let Some(running) = self.tunnels.lock().remove(id) {
            let _ = running.cancel_tx.send(true);
        }
    }

    /// Stop all active tunnels cleanly.
    pub fn stop_all(&self) {
        let mut guard = self.tunnels.lock();
        for (_, tunnel) in guard.drain() {
            let _ = tunnel.cancel_tx.send(true);
        }
    }
}

impl Drop for PortForwardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed RFC 1928 SOCKS5 `CONNECT` destination.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socks5Target {
    host: String,
    port: u16,
}

/// Complete an RFC 1928 SOCKS5 greeting + `CONNECT` request handshake over `stream`.
/// Returns `Ok(target)` on valid `CONNECT`, or `Err(socks5_reply_code)` after sending error reply.
async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Socks5Target, u8> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.map_err(|_| 0x01u8)?;
    if greeting[0] != 0x05 {
        return Err(0x01);
    }
    let nmethods = greeting[1] as usize;
    if nmethods == 0 {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(0xFF);
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await.map_err(|_| 0x01u8)?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(0xFF);
    }
    // Select method 0x00 (NO AUTHENTICATION REQUIRED) — proxy is bound strictly to loopback.
    stream.write_all(&[0x05, 0x00]).await.map_err(|_| 0x01u8)?;

    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr).await.map_err(|_| 0x01u8)?;
    if req_hdr[0] != 0x05 || req_hdr[2] != 0x00 {
        let _ = send_socks5_reply(stream, 0x01).await;
        return Err(0x01);
    }
    if req_hdr[1] != 0x01 {
        // Only CONNECT (0x01) is supported.
        let _ = send_socks5_reply(stream, 0x07).await;
        return Err(0x07);
    }

    let host = match req_hdr[3] {
        // IPv4 (4 bytes)
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await.map_err(|_| 0x01u8)?;
            Ipv4Addr::from(addr).to_string()
        }
        // DOMAINNAME (1-byte length + domain, resolved on remote SSH server to prevent DNS leaks)
        0x03 => {
            let len = stream.read_u8().await.map_err(|_| 0x01u8)? as usize;
            if len == 0 {
                let _ = send_socks5_reply(stream, 0x01).await;
                return Err(0x01);
            }
            let mut domain_bytes = vec![0u8; len];
            stream
                .read_exact(&mut domain_bytes)
                .await
                .map_err(|_| 0x01u8)?;
            let Ok(domain) = String::from_utf8(domain_bytes) else {
                let _ = send_socks5_reply(stream, 0x01).await;
                return Err(0x01);
            };
            if validate_ssh_host(&domain).is_err() {
                let _ = send_socks5_reply(stream, 0x02).await;
                return Err(0x02);
            }
            domain
        }
        // IPv6 (16 bytes)
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await.map_err(|_| 0x01u8)?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            let _ = send_socks5_reply(stream, 0x08).await;
            return Err(0x08);
        }
    };

    let port = stream.read_u16().await.map_err(|_| 0x01u8)?;
    if port == 0 {
        let _ = send_socks5_reply(stream, 0x05).await;
        return Err(0x05);
    }

    Ok(Socks5Target { host, port })
}

async fn send_socks5_reply<S: AsyncWrite + Unpin>(stream: &mut S, rep: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

async fn handle_socks5_connection(
    mut inbound: TcpStream,
    peer: std::net::SocketAddr,
    session: Arc<russh::client::Handle<crate::ssh::FjordClientHandler>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let target =
        match tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, socks5_handshake(&mut inbound)).await {
            Ok(Ok(t)) => t,
            _ => return,
        };

    match tokio::time::timeout(
        FORWARD_CHANNEL_OPEN_TIMEOUT,
        session.channel_open_direct_tcpip(
            target.host,
            target.port as u32,
            peer.ip().to_string(),
            peer.port() as u32,
        ),
    )
    .await
    {
        Ok(Ok(channel)) => {
            if tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, send_socks5_reply(&mut inbound, 0x00))
                .await
                .is_err_and(|_| true)
            {
                let _ = channel.close().await;
                return;
            }
            let mut ssh_stream = channel.into_stream();
            tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {}
                _ = tokio::io::copy_bidirectional_with_sizes(
                    &mut inbound,
                    &mut ssh_stream,
                    FORWARD_COPY_BUF_BYTES,
                    FORWARD_COPY_BUF_BYTES,
                ) => {}
            }
        }
        Ok(Err(err)) => {
            debug!("SOCKS5 direct-tcpip channel failed: {err}");
            let _ = tokio::time::timeout(
                SOCKS5_HANDSHAKE_TIMEOUT,
                send_socks5_reply(&mut inbound, 0x05),
            )
            .await;
        }
        Err(_) => {
            debug!("SOCKS5 direct-tcpip channel open timed out");
            let _ = tokio::time::timeout(
                SOCKS5_HANDSHAKE_TIMEOUT,
                send_socks5_reply(&mut inbound, 0x04),
            )
            .await;
        }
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

        let dyn_spec = DynamicForwardSpec {
            id: "test-dyn".to_string(),
            ssh: SshConfig::parse_target("alice@example.com").unwrap(),
            bind_host: "0.0.0.0".to_string(),
            bind_port: 1080,
        };
        let dyn_err = mgr.start_dynamic(dyn_spec).unwrap_err();
        assert!(dyn_err.contains("non-loopback"));
    }

    #[test]
    fn parses_rfc1928_socks5_handshakes_for_ipv4_domain_and_ipv6() {
        runtime().block_on(async {
            // 1. Domain name CONNECT (ATYP=0x03)
            let (mut client, mut server) = tokio::io::duplex(256);
            let req = tokio::spawn(async move {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut g = [0u8; 2];
                client.read_exact(&mut g).await.unwrap();
                assert_eq!(g, [0x05, 0x00]);
                let domain = b"api.internal.example";
                let mut pkt = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
                pkt.extend_from_slice(domain);
                pkt.extend_from_slice(&443u16.to_be_bytes());
                client.write_all(&pkt).await.unwrap();
            });
            let target = socks5_handshake(&mut server).await.unwrap();
            req.await.unwrap();
            assert_eq!(
                target,
                Socks5Target {
                    host: "api.internal.example".to_string(),
                    port: 443,
                }
            );

            // 2. IPv4 CONNECT (ATYP=0x01)
            let (mut client, mut server) = tokio::io::duplex(256);
            let req = tokio::spawn(async move {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut g = [0u8; 2];
                client.read_exact(&mut g).await.unwrap();
                client
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 10, 0, 0, 5, 0x15, 0x38])
                    .await
                    .unwrap();
            });
            let target = socks5_handshake(&mut server).await.unwrap();
            req.await.unwrap();
            assert_eq!(
                target,
                Socks5Target {
                    host: "10.0.0.5".to_string(),
                    port: 5432,
                }
            );

            // 3. Unsupported command BIND (0x02) -> returns 0x07
            let (mut client, mut server) = tokio::io::duplex(256);
            let req = tokio::spawn(async move {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut g = [0u8; 2];
                client.read_exact(&mut g).await.unwrap();
                client
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
                let mut rep = [0u8; 10];
                client.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep[1], 0x07);
            });
            assert_eq!(socks5_handshake(&mut server).await, Err(0x07));
            req.await.unwrap();
        });
    }
}
