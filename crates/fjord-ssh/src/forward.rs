//! Native Rust SSH port forwarding (`-L` local, `-R` remote, and `-D` dual-protocol SOCKS5 + HTTP CONNECT dynamic proxy) powered by `russh`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, oneshot, watch};
use tracing::{debug, info, warn};

use crate::ssh::{
    RemoteForwardRegistry, RemoteForwardTarget, SshConfig, acquire_pooled_session,
    connect_dedicated_for_remote_forward, is_non_retryable_ssh_error, runtime, validate_ssh_host,
};

const MAX_CONCURRENT_FORWARD_CONNS: usize = 256;
const MAX_PINNED_LOCAL_ADDRS: usize = 8;
const FORWARD_START_TIMEOUT: Duration = Duration::from_secs(90);
const FORWARD_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const FORWARD_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const FORWARD_HEALTH_POLL: Duration = Duration::from_millis(500);
const FORWARD_COPY_BUF_BYTES: usize = 64 * 1024;
const TUNNEL_RECONNECT_BACKOFF_MS: &[u64] = &[200, 500, 1_000, 2_000, 4_000, 8_000, 15_000, 30_000];

fn tunnel_reconnect_delay(attempt: u32) -> Duration {
    let idx = (attempt.saturating_sub(1) as usize)
        .min(TUNNEL_RECONNECT_BACKOFF_MS.len().saturating_sub(1));
    Duration::from_millis(TUNNEL_RECONNECT_BACKOFF_MS[idx])
}

pub(crate) async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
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

/// Specification for a dynamic proxy tunnel (`-D bind_host:bind_port`, RFC 1928 SOCKS5 + RFC 9110 HTTP CONNECT).
#[derive(Debug, Clone)]
pub struct DynamicForwardSpec {
    pub id: String,
    pub ssh: SshConfig,
    /// Local loopback bind address (defaults to `127.0.0.1`).
    pub bind_host: String,
    /// Local dynamic proxy listening port (`1..=65535`).
    pub bind_port: u16,
}

/// Live lifecycle state of a managed port-forward tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStatus {
    /// Initial bind and SSH handshake in progress.
    Starting,
    /// Tunnel is live and forwarding traffic.
    Active,
    /// Underlying SSH transport dropped; automatically reconnecting with exponential backoff.
    Reconnecting { attempt: u32 },
}

type TunnelReservation = (u64, watch::Sender<bool>, watch::Receiver<bool>);

struct RunningTunnel {
    token: u64,
    status: TunnelStatus,
    cancel_tx: watch::Sender<bool>,
    summary: String,
}

fn remove_tunnel_if_token(tunnels: &Mutex<HashMap<String, RunningTunnel>>, id: &str, token: u64) {
    let mut guard = tunnels.lock();
    if guard.get(id).is_some_and(|t| t.token == token) {
        guard.remove(id);
    }
}

fn set_tunnel_status_if_token(
    tunnels: &Mutex<HashMap<String, RunningTunnel>>,
    id: &str,
    token: u64,
    status: TunnelStatus,
    updated_summary: Option<String>,
) -> bool {
    let mut guard = tunnels.lock();
    if let Some(entry) = guard.get_mut(id)
        && entry.token == token
    {
        entry.status = status;
        if let Some(summary) = updated_summary {
            entry.summary = summary;
        }
        return true;
    }
    false
}

fn activate_tunnel_if_token(
    tunnels: &Mutex<HashMap<String, RunningTunnel>>,
    id: &str,
    token: u64,
    updated_summary: Option<String>,
) -> bool {
    set_tunnel_status_if_token(tunnels, id, token, TunnelStatus::Active, updated_summary)
}

/// Manages active SSH port-forwarding tunnels in the background Tokio runtime.
pub struct PortForwardManager {
    tunnels: Arc<Mutex<HashMap<String, RunningTunnel>>>,
    next_token: Arc<AtomicU64>,
    auto_reconnect: Arc<AtomicBool>,
}

impl Default for PortForwardManager {
    fn default() -> Self {
        Self {
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            next_token: Arc::new(AtomicU64::new(0)),
            auto_reconnect: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable automatic exponential-backoff reconnection when an SSH tunnel transport drops.
    pub fn set_auto_reconnect(&self, enabled: bool) {
        self.auto_reconnect.store(enabled, Ordering::Release);
    }

    pub fn auto_reconnect(&self) -> bool {
        self.auto_reconnect.load(Ordering::Acquire)
    }

    /// Returns the current lifecycle status of tunnel `id`, or `None` if stopped.
    pub fn status(&self, id: &str) -> Option<TunnelStatus> {
        self.tunnels.lock().get(id).map(|t| t.status)
    }

    /// Returns true if a tunnel with `id` is active or automatically reconnecting.
    pub fn is_active(&self, id: &str) -> bool {
        self.tunnels.lock().get(id).is_some_and(|t| {
            matches!(
                t.status,
                TunnelStatus::Active | TunnelStatus::Reconnecting { .. }
            )
        })
    }

    /// Returns true strictly when tunnel `id` has a live connected SSH transport.
    pub fn is_connected(&self, id: &str) -> bool {
        self.tunnels
            .lock()
            .get(id)
            .is_some_and(|t| t.status == TunnelStatus::Active)
    }

    /// List active (and reconnecting) tunnel summaries.
    pub fn active_summaries(&self) -> Vec<(String, String)> {
        self.tunnels
            .lock()
            .iter()
            .filter_map(|(k, v)| match v.status {
                TunnelStatus::Active => Some((k.clone(), v.summary.clone())),
                TunnelStatus::Reconnecting { attempt } => {
                    Some((k.clone(), format!("{} [reconnecting #{attempt}]", v.summary)))
                }
                TunnelStatus::Starting => None,
            })
            .collect()
    }

    /// Atomically reserve a tunnel slot before spawning its startup task so duplicate concurrent
    /// starts for the same `id` can never collide or orphan a listener.
    fn reserve_tunnel(
        &self,
        id: &str,
        summary: String,
    ) -> Result<Option<TunnelReservation>, String> {
        let mut guard = self.tunnels.lock();
        if let Some(existing) = guard.get(id) {
            if matches!(
                existing.status,
                TunnelStatus::Active | TunnelStatus::Reconnecting { .. }
            ) {
                return Ok(None);
            }
            return Err("Tunnel is already starting".to_string());
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        guard.insert(
            id.to_string(),
            RunningTunnel {
                token,
                status: TunnelStatus::Starting,
                cancel_tx: cancel_tx.clone(),
                summary,
            },
        );
        Ok(Some((token, cancel_tx, cancel_rx)))
    }

    /// Start a local port forward (`127.0.0.1:bind_port -> target_host:target_port` via SSH).
    pub fn start_local(&self, spec: LocalForwardSpec) -> Result<(), String> {
        if spec.bind_port == 0 || spec.target_port == 0 {
            return Err("Bind port and target port must be non-zero".to_string());
        }
        spec.ssh.validate()?;
        let target_host = spec
            .target_host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(spec.target_host.trim())
            .to_string();
        validate_ssh_host(&target_host)?;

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
            target_host,
            spec.target_port,
            spec.ssh.display_target()
        );

        let Some((token, cancel_tx, mut cancel_rx)) = self.reserve_tunnel(&spec.id, summary)?
        else {
            return Ok(());
        };
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

        let target_port = spec.target_port;
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();
        let tunnels_map = Arc::clone(&self.tunnels);
        let auto_reconnect = Arc::clone(&self.auto_reconnect);
        let task_cancel_tx = cancel_tx.clone();

        runtime().spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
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
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                let _ = ready_tx.send(Err(format!(
                    "Refusing non-loopback bound address for {bind_addr}"
                )));
                return;
            }

            let mut sink = |_bytes: &[u8]| {};
            let mut acquired = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                    return;
                }
                res = acquire_pooled_session(&ssh_cfg, &mut sink) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        drop(ssh_cfg);
                        remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };

            if !activate_tunnel_if_token(&tunnels_map, &tunnel_id, token, None) {
                drop(ssh_cfg);
                acquired.release().await;
                return;
            }
            info!(
                %tunnel_id,
                target_port,
                multiplexed = acquired.reused,
                "SSH local port forward started"
            );
            if ready_tx.send(Ok(())).is_err() {
                drop(ssh_cfg);
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                acquired.release().await;
                return;
            }

            let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_CONNS));

            'tunnel: loop {
                let session = Arc::clone(&acquired.handle);
                let transport_dead = Arc::new(Notify::new());
                let (session_cancel_tx, session_cancel_rx) = watch::channel(false);
                let mut user_stopped = false;

                loop {
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => {
                            debug!(%tunnel_id, "stopping local port forward");
                            user_stopped = true;
                            break;
                        }
                        _ = transport_dead.notified() => {
                            warn!(%tunnel_id, "local port forward SSH transport closed; will auto-reconnect");
                            break;
                        }
                        _ = tokio::time::sleep(FORWARD_HEALTH_POLL) => {
                            if acquired.handle.is_closed() {
                                warn!(%tunnel_id, "local port forward SSH transport closed; will auto-reconnect");
                                break;
                            }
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
                                    let mut stream_cancel = session_cancel_rx.clone();
                                    let transport_dead = Arc::clone(&transport_dead);
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let open_res = tokio::select! {
                                            _ = wait_cancelled(&mut stream_cancel) => return,
                                            res = tokio::time::timeout(
                                                FORWARD_CHANNEL_OPEN_TIMEOUT,
                                                session.channel_open_direct_tcpip(
                                                    target_host,
                                                    target_port as u32,
                                                    peer.ip().to_string(),
                                                    peer.port() as u32,
                                                ),
                                            ) => res,
                                        };
                                        match open_res {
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
                                                if session.is_closed() {
                                                    transport_dead.notify_one();
                                                }
                                            }
                                            Err(_) => {
                                                warn!("direct-tcpip channel open timed out");
                                                if session.is_closed() {
                                                    transport_dead.notify_one();
                                                }
                                            }
                                        }
                                    });
                                }
                                Err(err) if is_transient_accept_error(&err) => {
                                    debug!("transient port forward accept error: {err}");
                                }
                                Err(err) => {
                                    warn!("port forward accept error (retrying): {err}");
                                    tokio::select! {
                                        _ = wait_cancelled(&mut cancel_rx) => {
                                            user_stopped = true;
                                            break;
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    }
                                }
                            }
                        }
                    }
                }

                // Tear down streams tied to the closed transport while keeping the local listener bound.
                let _ = session_cancel_tx.send(true);
                if acquired.handle.is_closed() {
                    acquired.mark_broken();
                }
                acquired.release().await;

                if user_stopped || *cancel_rx.borrow() || !auto_reconnect.load(Ordering::Acquire) {
                    break 'tunnel;
                }

                // Exponential-backoff auto-reconnect preserving the bound local listener.
                let mut attempt: u32 = 0;
                loop {
                    attempt = attempt.saturating_add(1);
                    if !set_tunnel_status_if_token(
                        &tunnels_map,
                        &tunnel_id,
                        token,
                        TunnelStatus::Reconnecting { attempt },
                        None,
                    ) {
                        break 'tunnel;
                    }
                    let delay = tunnel_reconnect_delay(attempt);
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'tunnel,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    let mut sink = |_bytes: &[u8]| {};
                    let res = tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'tunnel,
                        res = acquire_pooled_session(&ssh_cfg, &mut sink) => res,
                    };
                    match res {
                        Ok(new_acquired) => {
                            if !activate_tunnel_if_token(&tunnels_map, &tunnel_id, token, None) {
                                new_acquired.release().await;
                                break 'tunnel;
                            }
                            info!(
                                %tunnel_id,
                                attempt,
                                multiplexed = new_acquired.reused,
                                "SSH local port forward reconnected"
                            );
                            acquired = new_acquired;
                            break;
                        }
                        Err(err) => {
                            if is_non_retryable_ssh_error(&err) {
                                warn!(
                                    %tunnel_id,
                                    %err,
                                    "stopping local port forward auto-reconnect after non-retryable error"
                                );
                                break 'tunnel;
                            }
                            warn!(%tunnel_id, attempt, %err, "local port forward reconnect failed; retrying");
                        }
                    }
                }
            }

            drop(ssh_cfg);
            let _ = task_cancel_tx.send(true);
            remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
        });

        // Wait with a bounded timeout for bind + SSH handshake outcome.
        match runtime().block_on(async {
            tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx).await
        }) {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => {
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
                Err("Port forward task exited unexpectedly".to_string())
            }
            Err(_) => {
                let _ = cancel_tx.send(true);
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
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
        let local_target_host = spec
            .local_target_host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(spec.local_target_host.trim())
            .to_string();
        validate_ssh_host(&local_target_host)?;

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

        let local_target_port = spec.local_target_port;
        let requested_port = spec.remote_bind_port;
        let display_target = spec.ssh.display_target();
        let initial_summary = format!(
            "R {}:{} -> {}:{} via {}",
            remote_bind_host,
            requested_port,
            local_target_host,
            local_target_port,
            display_target
        );
        let Some((token, cancel_tx, mut cancel_rx)) =
            self.reserve_tunnel(&spec.id, initial_summary)?
        else {
            return Ok(requested_port);
        };

        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<u16, String>>();

        let remote_bind_for_task = remote_bind_host.clone();
        let local_host_for_task = local_target_host.clone();
        let tunnels_map = Arc::clone(&self.tunnels);
        let auto_reconnect = Arc::clone(&self.auto_reconnect);
        let task_cancel_tx = cancel_tx.clone();
        runtime().spawn(async move {
            // Pin resolved local destination addresses once at startup (eliminates per-connection
            // DNS rebinding while keeping dual-stack `localhost` IPv4/IPv6 fallback working).
            let mut pinned_local_addrs: Vec<SocketAddr> = Vec::new();
            if let Ok(addrs) = tokio::net::lookup_host((
                local_host_for_task.as_str(),
                local_target_port,
            ))
            .await
            {
                for addr in addrs {
                    if !pinned_local_addrs.contains(&addr) {
                        pinned_local_addrs.push(addr);
                        if pinned_local_addrs.len() >= MAX_PINNED_LOCAL_ADDRS {
                            break;
                        }
                    }
                }
            }
            if pinned_local_addrs.is_empty() {
                drop(ssh_cfg);
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                let _ = ready_tx.send(Err(format!(
                    "Could not resolve local target host `{local_host_for_task}`"
                )));
                return;
            }

            let (mut session_cancel_tx, session_cancel_rx) = watch::channel(false);
            let mut registry = Arc::new(RemoteForwardRegistry::new(session_cancel_rx));
            let mut handle = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                    return;
                }
                res = connect_dedicated_for_remote_forward(&ssh_cfg, Arc::clone(&registry)) => match res {
                    Ok(h) => h,
                    Err(err) => {
                        drop(ssh_cfg);
                        remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };

            let mut bound_port = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                    if !handle.is_closed() {
                        let _ = tokio::time::timeout(
                            FORWARD_SHUTDOWN_TIMEOUT,
                            handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                        )
                        .await;
                    }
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
                            drop(ssh_cfg);
                            remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                            if !handle.is_closed() {
                                let _ = tokio::time::timeout(
                                    FORWARD_SHUTDOWN_TIMEOUT,
                                    handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                                )
                                .await;
                            }
                            let _ = ready_tx.send(Err(format!(
                                "SSH server returned invalid remote forward port {resolved}"
                            )));
                            return;
                        }
                        resolved
                    }
                    Ok(Err(err)) => {
                        drop(ssh_cfg);
                        remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                        if !handle.is_closed() {
                            let _ = tokio::time::timeout(
                                FORWARD_SHUTDOWN_TIMEOUT,
                                handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                            )
                            .await;
                        }
                        let _ = ready_tx.send(Err(format!(
                            "Remote tcpip-forward {remote_bind_for_task}:{requested_port} failed: {err}"
                        )));
                        return;
                    }
                    Err(_) => {
                        drop(ssh_cfg);
                        remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                        if !handle.is_closed() {
                            let _ = tokio::time::timeout(
                                FORWARD_SHUTDOWN_TIMEOUT,
                                handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                            )
                            .await;
                        }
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
                local_addrs: pinned_local_addrs.clone(),
            });

            let resolved_summary = format!(
                "R {}:{} -> {}:{} via {}",
                remote_bind_for_task,
                bound_port,
                local_host_for_task,
                local_target_port,
                display_target
            );
            if !activate_tunnel_if_token(
                &tunnels_map,
                &tunnel_id,
                token,
                Some(resolved_summary),
            ) {
                drop(ssh_cfg);
                let _ = session_cancel_tx.send(true);
                registry.clear();
                if !handle.is_closed() {
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.cancel_tcpip_forward(&remote_bind_for_task, bound_port),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                    )
                    .await;
                }
                return;
            }

            info!(
                %tunnel_id,
                bound_port,
                local_target_port,
                "SSH remote port forward started"
            );
            if ready_tx.send(Ok(bound_port as u16)).is_err() {
                drop(ssh_cfg);
                let _ = session_cancel_tx.send(true);
                let _ = task_cancel_tx.send(true);
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                registry.clear();
                if !handle.is_closed() {
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.cancel_tcpip_forward(&remote_bind_for_task, bound_port),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                    )
                    .await;
                }
                return;
            }

            // Monitor transport health and automatically re-establish remote `tcpip-forward` on drops.
            'remote_tunnel: loop {
                let mut user_stopped = false;
                loop {
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => {
                            debug!(%tunnel_id, "stopping remote port forward");
                            user_stopped = true;
                            break;
                        }
                        _ = tokio::time::sleep(FORWARD_HEALTH_POLL) => {
                            if handle.is_closed() {
                                warn!(%tunnel_id, "remote port forward SSH transport closed; will auto-reconnect");
                                break;
                            }
                        }
                    }
                }

                let _ = session_cancel_tx.send(true);
                registry.clear();
                if !handle.is_closed() {
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.cancel_tcpip_forward(&remote_bind_for_task, bound_port),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        FORWARD_SHUTDOWN_TIMEOUT,
                        handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                    )
                    .await;
                }

                if user_stopped || *cancel_rx.borrow() || !auto_reconnect.load(Ordering::Acquire) {
                    break 'remote_tunnel;
                }

                let mut attempt: u32 = 0;
                loop {
                    attempt = attempt.saturating_add(1);
                    if !set_tunnel_status_if_token(
                        &tunnels_map,
                        &tunnel_id,
                        token,
                        TunnelStatus::Reconnecting { attempt },
                        None,
                    ) {
                        break 'remote_tunnel;
                    }
                    let delay = tunnel_reconnect_delay(attempt);
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'remote_tunnel,
                        _ = tokio::time::sleep(delay) => {}
                    }

                    let (new_session_cancel_tx, new_session_cancel_rx) = watch::channel(false);
                    let new_registry = Arc::new(RemoteForwardRegistry::new(new_session_cancel_rx));
                    let new_handle = match tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'remote_tunnel,
                        res = connect_dedicated_for_remote_forward(&ssh_cfg, Arc::clone(&new_registry)) => res,
                    } {
                        Ok(h) => h,
                        Err(err) => {
                            if is_non_retryable_ssh_error(&err) {
                                warn!(
                                    %tunnel_id,
                                    %err,
                                    "stopping remote port forward auto-reconnect after non-retryable error"
                                );
                                break 'remote_tunnel;
                            }
                            warn!(%tunnel_id, attempt, %err, "remote port forward reconnect failed; retrying");
                            continue;
                        }
                    };

                    let fwd_res = tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => {
                            if !new_handle.is_closed() {
                                let _ = tokio::time::timeout(
                                    FORWARD_SHUTDOWN_TIMEOUT,
                                    new_handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                                )
                                .await;
                            }
                            break 'remote_tunnel;
                        }
                        res = tokio::time::timeout(
                            FORWARD_CHANNEL_OPEN_TIMEOUT,
                            new_handle.tcpip_forward(&remote_bind_for_task, requested_port as u32),
                        ) => res,
                    };

                    let new_port = match fwd_res {
                        Ok(Ok(port)) => {
                            let resolved = if port == 0 {
                                requested_port as u32
                            } else {
                                port
                            };
                            if resolved == 0 || resolved > u16::MAX as u32 {
                                warn!(%tunnel_id, resolved, "remote forward reconnect got invalid port; retrying");
                                if !new_handle.is_closed() {
                                    let _ = tokio::time::timeout(
                                        FORWARD_SHUTDOWN_TIMEOUT,
                                        new_handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                                    )
                                    .await;
                                }
                                continue;
                            }
                            resolved
                        }
                        Ok(Err(err)) => {
                            warn!(%tunnel_id, attempt, %err, "remote tcpip-forward re-registration failed; retrying");
                            if !new_handle.is_closed() {
                                let _ = tokio::time::timeout(
                                    FORWARD_SHUTDOWN_TIMEOUT,
                                    new_handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                                )
                                .await;
                            }
                            continue;
                        }
                        Err(_) => {
                            warn!(%tunnel_id, attempt, "remote tcpip-forward re-registration timed out; retrying");
                            if !new_handle.is_closed() {
                                let _ = tokio::time::timeout(
                                    FORWARD_SHUTDOWN_TIMEOUT,
                                    new_handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                                )
                                .await;
                            }
                            continue;
                        }
                    };

                    new_registry.set_target(RemoteForwardTarget {
                        bind_address: remote_bind_for_task.clone(),
                        bound_port: new_port,
                        local_addrs: pinned_local_addrs.clone(),
                    });
                    let updated_summary = format!(
                        "R {}:{} -> {}:{} via {}",
                        remote_bind_for_task,
                        new_port,
                        local_host_for_task,
                        local_target_port,
                        display_target
                    );
                    if !activate_tunnel_if_token(
                        &tunnels_map,
                        &tunnel_id,
                        token,
                        Some(updated_summary),
                    ) {
                        new_registry.clear();
                        let _ = new_session_cancel_tx.send(true);
                        if !new_handle.is_closed() {
                            let _ = tokio::time::timeout(
                                FORWARD_SHUTDOWN_TIMEOUT,
                                new_handle.cancel_tcpip_forward(&remote_bind_for_task, new_port),
                            )
                            .await;
                            let _ = tokio::time::timeout(
                                FORWARD_SHUTDOWN_TIMEOUT,
                                new_handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                            )
                            .await;
                        }
                        break 'remote_tunnel;
                    }

                    info!(%tunnel_id, attempt, bound_port = new_port, "SSH remote port forward reconnected");
                    session_cancel_tx = new_session_cancel_tx;
                    registry = new_registry;
                    handle = new_handle;
                    bound_port = new_port;
                    break;
                }
            }

            drop(ssh_cfg);
            let _ = task_cancel_tx.send(true);
            remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
        });

        match runtime().block_on(async {
            tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx).await
        }) {
            Ok(Ok(Ok(bound_port))) => Ok(bound_port),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => {
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
                Err("Remote port forward task exited unexpectedly".to_string())
            }
            Err(_) => {
                let _ = cancel_tx.send(true);
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
                Err("Timed out starting SSH remote port forward".to_string())
            }
        }
    }

    /// Start a local dual-protocol dynamic proxy (`-D bind_host:bind_port` via SSH).
    ///
    /// Automatically detects RFC 1928 SOCKS5 (`0x05` greeting) and RFC 9110 HTTP `CONNECT`
    /// requests on the same loopback listener port.
    pub fn start_dynamic(&self, spec: DynamicForwardSpec) -> Result<(), String> {
        if spec.bind_port == 0 {
            return Err("Dynamic proxy bind port must be non-zero".to_string());
        }
        spec.ssh.validate()?;

        let bind_host = if spec.bind_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            spec.bind_host.trim().to_string()
        };
        if !is_loopback_bind_host(&bind_host) {
            return Err(format!(
                "Refusing non-loopback dynamic proxy bind address `{bind_host}` (use 127.0.0.1, ::1, or localhost)"
            ));
        }
        let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
            format!("[{bind_host}]:{}", spec.bind_port)
        } else {
            format!("{bind_host}:{}", spec.bind_port)
        };
        let summary = format!(
            "D {}:{} (SOCKS5 + HTTP) via {}",
            bind_host,
            spec.bind_port,
            spec.ssh.display_target()
        );

        let Some((token, cancel_tx, mut cancel_rx)) = self.reserve_tunnel(&spec.id, summary)?
        else {
            return Ok(());
        };
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let ssh_cfg = spec.ssh.clone();
        let tunnel_id = spec.id.clone();
        let tunnels_map = Arc::clone(&self.tunnels);
        let auto_reconnect = Arc::clone(&self.auto_reconnect);
        let task_cancel_tx = cancel_tx.clone();

        runtime().spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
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
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                let _ = ready_tx.send(Err(format!(
                    "Refusing non-loopback bound address for {bind_addr}"
                )));
                return;
            }

            let mut sink = |_bytes: &[u8]| {};
            let mut acquired = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => {
                    drop(ssh_cfg);
                    remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                    return;
                }
                res = acquire_pooled_session(&ssh_cfg, &mut sink) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        drop(ssh_cfg);
                        remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };

            if !activate_tunnel_if_token(&tunnels_map, &tunnel_id, token, None) {
                drop(ssh_cfg);
                acquired.release().await;
                return;
            }
            info!(
                %tunnel_id,
                multiplexed = acquired.reused,
                "SSH dynamic proxy started"
            );
            if ready_tx.send(Ok(())).is_err() {
                drop(ssh_cfg);
                remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
                acquired.release().await;
                return;
            }

            let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_CONNS));

            'dyn_tunnel: loop {
                let session = Arc::clone(&acquired.handle);
                let transport_dead = Arc::new(Notify::new());
                let (session_cancel_tx, session_cancel_rx) = watch::channel(false);
                let mut user_stopped = false;

                loop {
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => {
                            debug!(%tunnel_id, "stopping dynamic proxy");
                            user_stopped = true;
                            break;
                        }
                        _ = transport_dead.notified() => {
                            warn!(%tunnel_id, "dynamic proxy SSH transport closed; will auto-reconnect");
                            break;
                        }
                        _ = tokio::time::sleep(FORWARD_HEALTH_POLL) => {
                            if acquired.handle.is_closed() {
                                warn!(%tunnel_id, "dynamic proxy SSH transport closed; will auto-reconnect");
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((inbound, peer)) => {
                                    let _ = inbound.set_nodelay(true);
                                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                        warn!(%tunnel_id, "dynamic proxy concurrency limit ({MAX_CONCURRENT_FORWARD_CONNS}) reached; dropping connection");
                                        drop(inbound);
                                        continue;
                                    };
                                    let session = Arc::clone(&session);
                                    let stream_cancel = session_cancel_rx.clone();
                                    let transport_dead = Arc::clone(&transport_dead);
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        handle_dynamic_connection(
                                            inbound,
                                            peer,
                                            session,
                                            stream_cancel,
                                            transport_dead,
                                        )
                                        .await;
                                    });
                                }
                                Err(err) if is_transient_accept_error(&err) => {
                                    debug!("transient dynamic proxy accept error: {err}");
                                }
                                Err(err) => {
                                    warn!("dynamic proxy accept error (retrying): {err}");
                                    tokio::select! {
                                        _ = wait_cancelled(&mut cancel_rx) => {
                                            user_stopped = true;
                                            break;
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    }
                                }
                            }
                        }
                    }
                }

                let _ = session_cancel_tx.send(true);
                if acquired.handle.is_closed() {
                    acquired.mark_broken();
                }
                acquired.release().await;

                if user_stopped || *cancel_rx.borrow() || !auto_reconnect.load(Ordering::Acquire) {
                    break 'dyn_tunnel;
                }

                let mut attempt: u32 = 0;
                loop {
                    attempt = attempt.saturating_add(1);
                    if !set_tunnel_status_if_token(
                        &tunnels_map,
                        &tunnel_id,
                        token,
                        TunnelStatus::Reconnecting { attempt },
                        None,
                    ) {
                        break 'dyn_tunnel;
                    }
                    let delay = tunnel_reconnect_delay(attempt);
                    tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'dyn_tunnel,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    let mut sink = |_bytes: &[u8]| {};
                    let res = tokio::select! {
                        _ = wait_cancelled(&mut cancel_rx) => break 'dyn_tunnel,
                        res = acquire_pooled_session(&ssh_cfg, &mut sink) => res,
                    };
                    match res {
                        Ok(new_acquired) => {
                            if !activate_tunnel_if_token(&tunnels_map, &tunnel_id, token, None) {
                                new_acquired.release().await;
                                break 'dyn_tunnel;
                            }
                            info!(
                                %tunnel_id,
                                attempt,
                                multiplexed = new_acquired.reused,
                                "SSH dynamic proxy reconnected"
                            );
                            acquired = new_acquired;
                            break;
                        }
                        Err(err) => {
                            if is_non_retryable_ssh_error(&err) {
                                warn!(
                                    %tunnel_id,
                                    %err,
                                    "stopping dynamic proxy auto-reconnect after non-retryable error"
                                );
                                break 'dyn_tunnel;
                            }
                            warn!(%tunnel_id, attempt, %err, "dynamic proxy reconnect failed; retrying");
                        }
                    }
                }
            }

            drop(ssh_cfg);
            let _ = task_cancel_tx.send(true);
            remove_tunnel_if_token(&tunnels_map, &tunnel_id, token);
        });

        match runtime().block_on(async {
            tokio::time::timeout(FORWARD_START_TIMEOUT, ready_rx).await
        }) {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => {
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
                Err("Dynamic SOCKS5 task exited unexpectedly".to_string())
            }
            Err(_) => {
                let _ = cancel_tx.send(true);
                remove_tunnel_if_token(&self.tunnels, &spec.id, token);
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
const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Parsed RFC 1928 SOCKS5 or RFC 9110 HTTP `CONNECT` destination.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socks5Target {
    host: String,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DynamicProxyProtocol {
    Socks5,
    HttpConnect { trailing: Vec<u8> },
}

/// Complete an RFC 1928 SOCKS5 greeting + `CONNECT` request handshake over `stream`.
/// Returns `Ok(target)` on valid `CONNECT`, or `Err(socks5_reply_code)` after sending error reply.
#[cfg(test)]
async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Socks5Target, u8> {
    let first = stream.read_u8().await.map_err(|_| 0x01u8)?;
    if first != 0x05 {
        return Err(0x01);
    }
    socks5_handshake_after_version(stream).await
}

/// Complete RFC 1928 SOCKS5 handshake after the initial version byte (`0x05`) has already been read.
async fn socks5_handshake_after_version<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Socks5Target, u8> {
    let nmethods = stream.read_u8().await.map_err(|_| 0x01u8)? as usize;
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
    let _ = stream.flush().await;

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
        .await?;
    stream.flush().await
}

async fn send_http_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status_line: &str,
    extra_headers: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status_line}\r\n{extra_headers}Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn find_http_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

/// Parse an RFC 9110 §9.3.6 `CONNECT` authority (`host:port` or `[ipv6]:port`).
fn parse_http_connect_authority(authority: &str) -> Result<Socks5Target, u16> {
    if authority.is_empty()
        || authority.contains("://")
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(400);
    }

    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']').ok_or(400u16)?;
        let port_str = after.strip_prefix(':').ok_or(400u16)?;
        // Reject invalid IPv6 literals inside brackets.
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(400);
        }
        (ipv6.to_string(), port_str)
    } else {
        let (host, port_str) = authority.rsplit_once(':').ok_or(400u16)?;
        // Unbracketed IPv6 literals contain additional colons and are invalid in authority-form.
        if host.contains(':') {
            return Err(400);
        }
        (host.to_string(), port_str)
    };

    if host.is_empty() || validate_ssh_host(&host).is_err() {
        return Err(400);
    }
    let port = port_str.parse::<u16>().map_err(|_| 400u16)?;
    if port == 0 {
        return Err(400);
    }

    Ok(Socks5Target { host, port })
}

/// Complete an RFC 9110 §9.3.6 HTTP `CONNECT` proxy handshake after reading `first_byte`.
/// Returns `Ok((target, trailing_pipelined_bytes))` or `Err(http_status_code)` after sending error reply.
async fn http_connect_handshake_with_first_byte<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    first_byte: u8,
) -> Result<(Socks5Target, Vec<u8>), u16> {
    if !first_byte.is_ascii_alphabetic() {
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    }

    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut tmp = [0u8; 1024];

    let (header_end, body_start) = loop {
        if let Some(pos) = find_http_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
            let _ = send_http_error(stream, "431 Request Header Fields Too Large", "").await;
            return Err(431);
        }
        let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
        if n == 0 {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(400);
        }
        let remaining = MAX_HTTP_CONNECT_HEADER_BYTES.saturating_sub(buf.len());
        let to_copy = n.min(remaining);
        buf.extend_from_slice(&tmp[..to_copy]);
        if n > remaining && find_http_header_end(&buf).is_none() {
            let _ = send_http_error(stream, "431 Request Header Fields Too Large", "").await;
            return Err(431);
        }
    };

    let Ok(header_text) = std::str::from_utf8(&buf[..header_end]) else {
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    };
    let trailing = buf[body_start..].to_vec();

    let mut lines = header_text.split('\n');
    let Some(raw_req_line) = lines.next() else {
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    };
    let req_line = raw_req_line.strip_suffix('\r').unwrap_or(raw_req_line);
    if req_line.contains('\r') {
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    }

    let mut parts = req_line.split(' ');
    let (Some(method), Some(authority), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    };

    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        if version.starts_with("HTTP/") {
            let _ = send_http_error(stream, "505 HTTP Version Not Supported", "").await;
            return Err(505);
        }
        let _ = send_http_error(stream, "400 Bad Request", "").await;
        return Err(400);
    }

    if method != "CONNECT" {
        let _ = send_http_error(stream, "405 Method Not Allowed", "Allow: CONNECT\r\n").await;
        return Err(405);
    }

    let target = match parse_http_connect_authority(authority) {
        Ok(t) => t,
        Err(code) => {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(code);
        }
    };

    // Validate header lines and reject request smuggling (Transfer-Encoding or non-zero Content-Length).
    for raw_line in lines {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(400);
        }
        let Some((name, val)) = line.split_once(':') else {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(400);
        };
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(400);
        }
        if name.trim().eq_ignore_ascii_case("content-length") && val.trim() != "0" {
            let _ = send_http_error(stream, "400 Bad Request", "").await;
            return Err(400);
        }
    }

    Ok((target, trailing))
}

async fn handle_dynamic_connection(
    mut inbound: TcpStream,
    peer: std::net::SocketAddr,
    session: Arc<russh::client::Handle<crate::ssh::FjordClientHandler>>,
    mut cancel_rx: watch::Receiver<bool>,
    transport_dead: Arc<Notify>,
) {
    let first_byte = tokio::select! {
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, inbound.read_u8()) => match res {
            Ok(Ok(b)) => b,
            _ => return,
        }
    };

    let (target, protocol) = if first_byte == 0x05 {
        let target = tokio::select! {
            _ = wait_cancelled(&mut cancel_rx) => return,
            res = tokio::time::timeout(
                SOCKS5_HANDSHAKE_TIMEOUT,
                socks5_handshake_after_version(&mut inbound),
            ) => match res {
                Ok(Ok(t)) => t,
                _ => return,
            }
        };
        (target, DynamicProxyProtocol::Socks5)
    } else {
        let (target, trailing) = tokio::select! {
            _ = wait_cancelled(&mut cancel_rx) => return,
            res = tokio::time::timeout(
                SOCKS5_HANDSHAKE_TIMEOUT,
                http_connect_handshake_with_first_byte(&mut inbound, first_byte),
            ) => match res {
                Ok(Ok(parsed)) => parsed,
                _ => return,
            }
        };
        (target, DynamicProxyProtocol::HttpConnect { trailing })
    };

    let open_res = tokio::select! {
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = tokio::time::timeout(
            FORWARD_CHANNEL_OPEN_TIMEOUT,
            session.channel_open_direct_tcpip(
                target.host,
                target.port as u32,
                peer.ip().to_string(),
                peer.port() as u32,
            ),
        ) => res,
    };

    match open_res {
        Ok(Ok(channel)) => {
            let reply_ok = match &protocol {
                DynamicProxyProtocol::Socks5 => matches!(
                    tokio::time::timeout(
                        SOCKS5_HANDSHAKE_TIMEOUT,
                        send_socks5_reply(&mut inbound, 0x00),
                    )
                    .await,
                    Ok(Ok(()))
                ),
                DynamicProxyProtocol::HttpConnect { .. } => matches!(
                    tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
                        inbound
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await?;
                        inbound.flush().await
                    })
                    .await,
                    Ok(Ok(()))
                ),
            };
            if !reply_ok {
                let _ = channel.close().await;
                return;
            }
            let mut ssh_stream = channel.into_stream();
            if let DynamicProxyProtocol::HttpConnect { trailing } = protocol
                && !trailing.is_empty()
                && (ssh_stream.write_all(&trailing).await.is_err()
                    || ssh_stream.flush().await.is_err())
            {
                return;
            }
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
            debug!("Dynamic proxy direct-tcpip channel failed: {err}");
            if session.is_closed() {
                transport_dead.notify_one();
            }
            let _ = tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
                match protocol {
                    DynamicProxyProtocol::Socks5 => send_socks5_reply(&mut inbound, 0x05).await,
                    DynamicProxyProtocol::HttpConnect { .. } => {
                        send_http_error(&mut inbound, "502 Bad Gateway", "").await
                    }
                }
            })
            .await;
        }
        Err(_) => {
            debug!("Dynamic proxy direct-tcpip channel open timed out");
            if session.is_closed() {
                transport_dead.notify_one();
            }
            let _ = tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
                match protocol {
                    DynamicProxyProtocol::Socks5 => send_socks5_reply(&mut inbound, 0x04).await,
                    DynamicProxyProtocol::HttpConnect { .. } => {
                        send_http_error(&mut inbound, "504 Gateway Timeout", "").await
                    }
                }
            })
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

    #[test]
    fn parses_rfc9110_http_connect_handshakes_and_guards_against_abuse() {
        runtime().block_on(async {
            // 1. Valid domain CONNECT with pipelined TLS bytes
            let (mut client, mut server) = tokio::io::duplex(512);
            let req = tokio::spawn(async move {
                client
                    .write_all(
                        b"CONNECT api.internal.example:443 HTTP/1.1\r\nHost: api.internal.example:443\r\nUser-Agent: curl/8.0\r\n\r\nPIPELINED",
                    )
                    .await
                    .unwrap();
            });
            let first = server.read_u8().await.unwrap();
            let (target, trailing) = http_connect_handshake_with_first_byte(&mut server, first)
                .await
                .unwrap();
            req.await.unwrap();
            assert_eq!(
                target,
                Socks5Target {
                    host: "api.internal.example".to_string(),
                    port: 443,
                }
            );
            assert_eq!(trailing, b"PIPELINED");

            // 2. Valid bracketed IPv6 CONNECT
            let (mut client, mut server) = tokio::io::duplex(512);
            let req = tokio::spawn(async move {
                client
                    .write_all(b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n")
                    .await
                    .unwrap();
            });
            let first = server.read_u8().await.unwrap();
            let (target, trailing) = http_connect_handshake_with_first_byte(&mut server, first)
                .await
                .unwrap();
            req.await.unwrap();
            assert_eq!(
                target,
                Socks5Target {
                    host: "::1".to_string(),
                    port: 8443,
                }
            );
            assert!(trailing.is_empty());

            // 3. Non-CONNECT HTTP method returns 405 Method Not Allowed
            let (mut client, mut server) = tokio::io::duplex(512);
            let req = tokio::spawn(async move {
                client
                    .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                    .await
                    .unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                let resp_str = String::from_utf8_lossy(&resp);
                assert!(resp_str.starts_with("HTTP/1.1 405 Method Not Allowed"));
                assert!(resp_str.contains("Allow: CONNECT"));
            });
            let first = server.read_u8().await.unwrap();
            assert_eq!(
                http_connect_handshake_with_first_byte(&mut server, first).await,
                Err(405)
            );
            drop(server);
            req.await.unwrap();

            // 4. Request smuggling (Transfer-Encoding or non-zero Content-Length) returns 400
            let (mut client, mut server) = tokio::io::duplex(512);
            let req = tokio::spawn(async move {
                client
                    .write_all(
                        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 42\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"));
            });
            let first = server.read_u8().await.unwrap();
            assert_eq!(
                http_connect_handshake_with_first_byte(&mut server, first).await,
                Err(400)
            );
            drop(server);
            req.await.unwrap();

            // 5. Invalid authority (scheme/path/port 0/credentials) returns 400
            for bad in [
                "http://example.com:443",
                "user@example.com:443",
                "example.com:0",
                "example.com/path:443",
                "::1:443",
            ] {
                assert_eq!(parse_http_connect_authority(bad), Err(400));
            }
        });
    }

    #[test]
    fn tunnel_reservation_prevents_duplicate_starts_and_stale_token_removals() {
        let mgr = PortForwardManager::new();
        let (tok1, _tx1, rx1) = mgr
            .reserve_tunnel("t1", "L 127.0.0.1:8080".to_string())
            .unwrap()
            .expect("first reservation succeeds");
        assert!(!mgr.is_active("t1"));
        assert!(mgr.active_summaries().is_empty());

        // Second concurrent start for the same ID while still starting must fail cleanly.
        assert!(
            mgr.reserve_tunnel("t1", "L 127.0.0.1:8080".to_string())
                .is_err()
        );

        // Activating with the right token marks it active; duplicate start now returns Ok(None).
        assert!(activate_tunnel_if_token(&mgr.tunnels, "t1", tok1, None));
        assert!(mgr.is_active("t1"));
        assert!(
            mgr.reserve_tunnel("t1", "L 127.0.0.1:8080".to_string())
                .unwrap()
                .is_none()
        );

        // Stopping signals cancellation and clears the slot immediately.
        mgr.stop("t1");
        assert!(*rx1.borrow());
        assert!(!mgr.is_active("t1"));

        // Re-reserving gets a new token; cleanup from the old token must NOT remove the new tunnel.
        let (tok2, _tx2, _rx2) = mgr
            .reserve_tunnel("t1", "L 127.0.0.1:8080".to_string())
            .unwrap()
            .expect("second reservation succeeds");
        assert_ne!(tok1, tok2);
        assert!(activate_tunnel_if_token(&mgr.tunnels, "t1", tok2, None));
        remove_tunnel_if_token(&mgr.tunnels, "t1", tok1);
        assert!(mgr.is_active("t1"));
        remove_tunnel_if_token(&mgr.tunnels, "t1", tok2);
        assert!(!mgr.is_active("t1"));
    }
}
