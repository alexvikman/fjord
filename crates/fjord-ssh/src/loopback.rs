//! Self-contained in-process loopback SSH-2, SFTP v3, JumpHost, port-forwarding,
//! HTTP CONNECT proxy, SOCKS5 proxy, and TCP echo servers for headless probes and integration tests.
//!
//! Binds exclusively to `127.0.0.1:0` (ephemeral loopback ports), generates ephemeral Ed25519
//! keys/certificates in memory, uses isolated temporary directories, and never touches
//! `~/.ssh/known_hosts` or external networks.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use parking_lot::Mutex;
use russh::keys::ssh_key::certificate::{self, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Handler, Msg, Response, RunningServerHandle, Server, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Preferred, Pty, Sig, cipher, kex, mac};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::SessionSize;
use crate::ssh::{HostKeyPolicy, SshAuth, SshConfig};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

/// Generate a deterministic or fresh ephemeral Ed25519 private key in memory.
pub fn ephemeral_ed25519_key(seed: u8) -> PrivateKey {
    let mut bytes = [seed; 32];
    let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    for (i, b) in seq.iter().enumerate() {
        bytes[i] ^= *b;
    }
    let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&bytes);
    PrivateKey::from(kp)
}

/// Load an unencrypted OpenSSH private key file into memory (used by Docker interop probes).
pub fn load_openssh_private_key(path: &Path) -> Result<PrivateKey, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read key file failed: {e}"))?;
    PrivateKey::from_openssh(&raw).map_err(|e| format!("parse OpenSSH private key failed: {e}"))
}

/// Sign an OpenSSH host certificate for `host_key` using `ca_key`.
pub fn sign_host_certificate(
    host_key: &PrivateKey,
    ca_key: &PrivateKey,
    principals: &[&str],
    valid_after: u64,
    valid_before: u64,
) -> Result<Certificate, String> {
    let nonce = [0x5Au8; 32];
    let mut builder = certificate::Builder::new(
        nonce,
        host_key.public_key(),
        valid_after,
        valid_before,
    )
    .map_err(|e| format!("cert builder init failed: {e}"))?;
    builder
        .serial(1)
        .map_err(|e| format!("cert serial failed: {e}"))?;
    builder
        .key_id("fjord-loopback-host-cert")
        .map_err(|e| format!("cert key_id failed: {e}"))?;
    builder
        .cert_type(CertType::Host)
        .map_err(|e| format!("cert type failed: {e}"))?;
    for p in principals {
        builder
            .valid_principal(*p)
            .map_err(|e| format!("cert principal failed: {e}"))?;
    }
    builder
        .sign(ca_key)
        .map_err(|e| format!("cert sign failed: {e}"))
}

/// Configuration for [`LoopbackSshServer`].
#[derive(Clone)]
pub struct LoopbackSshOptions {
    pub username: String,
    pub password: Option<String>,
    /// Optional RFC 4252 §7 authorized public keys for `publickey` authentication.
    pub authorized_public_keys: Vec<PublicKey>,
    /// Optional RFC 4256 `keyboard-interactive` prompt + expected answer.
    pub mfa_challenge: Option<(String, String)>,
    pub host_key: Option<PrivateKey>,
    pub host_certificate: Option<Certificate>,
    pub sftp_root: Option<PathBuf>,
    /// Whether the `sftp` subsystem is enabled (set `false` to test automatic SCP fallback).
    pub allow_sftp: bool,
    pub allow_direct_tcpip: bool,
    pub allow_tcpip_forward: bool,
    /// When true, after authentication succeeds the server proactively attempts unsolicited
    /// `x11`, `direct-tcpip`, and `forwarded-streamlocal` channel opens to verify the client
    /// rejects them fail-closed.
    pub probe_unsolicited_channels: bool,
    pub banner: Option<String>,
    /// Optional custom SSH `Preferred` algorithm suite (e.g. legacy SHA-1/CBC to verify
    /// Fjord's hardened allowlist rejects weak cryptography).
    pub preferred_override: Option<Preferred>,
    /// Optional cap on bytes returned per `SSH_FXP_READ` response to exercise short-read handling.
    pub sftp_max_read_chunk: Option<usize>,
    /// Whether SFTP `SSH_FXP_VERSION` advertises `posix-rename@openssh.com` (default `true`).
    pub sftp_advertise_posix_rename: bool,
    /// One-shot fault injection: abruptly disconnect the SSH session after N `SSH_FXP_READ`
    /// packets on the first connection to test automatic SFTP reconnect + resume.
    pub sftp_drop_once_after_reads: Option<u64>,
    /// One-shot fault injection: abruptly disconnect the SSH session after N `SSH_FXP_WRITE`
    /// packets on the first connection to test automatic SFTP reconnect + resume.
    pub sftp_drop_once_after_writes: Option<u64>,
    /// When true, reverse batches of >= 2 pipelined SFTP responses before sending them back
    /// to test out-of-order response matching per `draft-ietf-secsh-filexfer-02`.
    pub sftp_reorder_replies: bool,
    /// Optional artificial round-trip delay injected once per flushed SFTP request batch to
    /// model real WAN RTT (e.g. 20ms) when benchmarking small-file pipelining.
    pub sftp_rtt_delay: Option<Duration>,
    /// When true, bind on `[::1]:0` (IPv6 loopback) instead of `127.0.0.1:0`.
    pub bind_ipv6: bool,
}

impl Default for LoopbackSshOptions {
    fn default() -> Self {
        Self {
            username: "fjord-probe".to_string(),
            password: Some("loopback-secret".to_string()),
            authorized_public_keys: Vec::new(),
            mfa_challenge: None,
            host_key: None,
            host_certificate: None,
            sftp_root: None,
            allow_sftp: true,
            allow_direct_tcpip: true,
            allow_tcpip_forward: true,
            probe_unsolicited_channels: false,
            banner: None,
            preferred_override: None,
            sftp_max_read_chunk: None,
            sftp_advertise_posix_rename: true,
            sftp_drop_once_after_reads: None,
            sftp_drop_once_after_writes: None,
            sftp_reorder_replies: false,
            sftp_rtt_delay: None,
            bind_ipv6: false,
        }
    }
}

impl LoopbackSshOptions {
    /// Build options for a server offering ONLY legacy weak KEX (`diffie-hellman-group14-sha1`)
    /// and weak MAC (`hmac-sha1`) so tests can verify Fjord refuses insecure handshakes.
    pub fn weak_legacy_kex() -> Self {
        let pref = Preferred {
            kex: Cow::Borrowed(&[kex::DH_G14_SHA1]),
            mac: Cow::Borrowed(&[mac::HMAC_SHA1]),
            ..Default::default()
        };
        Self {
            preferred_override: Some(pref),
            ..Default::default()
        }
    }

    /// Build options for a server offering ONLY legacy CBC cipher (`aes256-cbc`) so tests can
    /// verify Fjord's cipher allowlist refuses non-AEAD/non-CTR CBC ciphers.
    pub fn weak_legacy_cbc_cipher() -> Self {
        let pref = Preferred {
            cipher: Cow::Borrowed(&[cipher::AES_256_CBC]),
            ..Default::default()
        };
        Self {
            preferred_override: Some(pref),
            ..Default::default()
        }
    }
}

/// Live server-side telemetry captured by [`LoopbackSshServer`] for assertions.
#[derive(Debug, Default, Clone)]
pub struct LoopbackServerTelemetry {
    pub auth_success_count: u64,
    pub received_env: Vec<(String, String)>,
    pub received_resizes: Vec<(u32, u32, u32, u32)>,
    pub received_signals: Vec<String>,
    pub exec_commands: Vec<String>,
    pub sftp_requests: u64,
    pub direct_tcpip_opens: u64,
    pub tcpip_forwards: Vec<(String, u32)>,
    pub unsolicited_channels_rejected: Vec<&'static str>,
    pub unsolicited_channels_accepted: Vec<&'static str>,
}

/// Running in-process SSH-2 + SFTP v3 loopback server. Shuts down cleanly on drop.
pub struct LoopbackSshServer {
    addr: SocketAddr,
    host_public_key: PublicKey,
    sftp_root: PathBuf,
    owns_sftp_root: bool,
    username: String,
    password: Option<String>,
    telemetry: Arc<Mutex<LoopbackServerTelemetry>>,
    active_sessions: Arc<Mutex<Vec<server::Handle>>>,
    handle: RunningServerHandle,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackSshServer {
    /// Start an in-process loopback SSH/SFTP server on `127.0.0.1:0`.
    pub async fn start(opts: LoopbackSshOptions) -> Result<Self, String> {
        let host_key = opts.host_key.unwrap_or_else(|| ephemeral_ed25519_key(0x31));
        let host_public_key = host_key.public_key().clone();

        let (sftp_root, owns_sftp_root) = match opts.sftp_root {
            Some(dir) => {
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("create sftp_root failed: {e}"))?;
                (dir, false)
            }
            None => {
                let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
                let dir = std::env::temp_dir()
                    .join(format!("fjord-loopback-sftp-{}-{id}", std::process::id()));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("create temp sftp_root failed: {e}"))?;
                (dir, true)
            }
        };

        let mut methods = MethodSet::empty();
        if !opts.authorized_public_keys.is_empty() {
            methods.push(MethodKind::PublicKey);
        }
        if opts.password.is_some() {
            methods.push(MethodKind::Password);
        }
        if opts.mfa_challenge.is_some() {
            methods.push(MethodKind::KeyboardInteractive);
        }

        let mut cfg = server::Config {
            methods,
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            nodelay: true,
            ..Default::default()
        };
        if let Some(pref) = opts.preferred_override {
            cfg.preferred = pref;
        }
        cfg.keys.push(host_key);
        if let Some(cert) = opts.host_certificate {
            cfg.certificates.push(cert);
        }

        let bind_addr = if opts.bind_ipv6 {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("bind loopback SSH listener on {bind_addr} failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;

        let telemetry = Arc::new(Mutex::new(LoopbackServerTelemetry::default()));
        let active_sessions = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(SharedServerState {
            username: opts.username.clone(),
            password: opts.password.clone(),
            authorized_public_keys: opts.authorized_public_keys,
            mfa_challenge: opts.mfa_challenge,
            sftp_root: sftp_root.clone(),
            allow_sftp: opts.allow_sftp,
            allow_direct_tcpip: opts.allow_direct_tcpip,
            allow_tcpip_forward: opts.allow_tcpip_forward,
            probe_unsolicited_channels: opts.probe_unsolicited_channels,
            banner: opts.banner,
            sftp_max_read_chunk: opts.sftp_max_read_chunk,
            sftp_advertise_posix_rename: opts.sftp_advertise_posix_rename,
            sftp_drop_once_after_reads: opts.sftp_drop_once_after_reads,
            sftp_drop_once_after_writes: opts.sftp_drop_once_after_writes,
            sftp_reorder_replies: opts.sftp_reorder_replies,
            sftp_rtt_delay: opts.sftp_rtt_delay,
            sftp_read_drop_fired: AtomicBool::new(false),
            sftp_write_drop_fired: AtomicBool::new(false),
            active_sessions: Arc::clone(&active_sessions),
            telemetry: Arc::clone(&telemetry),
        });

        let mut factory = LoopbackServerFactory { shared };
        let cfg = Arc::new(cfg);

        // Spawn the accept loop on the current Tokio runtime.
        let (handle_tx, handle_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let running = factory.run_on_socket(cfg, &listener);
            let _ = handle_tx.send(running.handle());
            let _ = running.await;
        });

        let handle = handle_rx
            .await
            .map_err(|_| "loopback SSH server failed to start".to_string())?;

        Ok(Self {
            addr,
            host_public_key,
            sftp_root,
            owns_sftp_root,
            username: opts.username,
            password: opts.password,
            telemetry,
            active_sessions,
            handle,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn host_public_key(&self) -> &PublicKey {
        &self.host_public_key
    }

    pub fn sftp_root(&self) -> &Path {
        &self.sftp_root
    }

    pub fn telemetry(&self) -> LoopbackServerTelemetry {
        self.telemetry.lock().clone()
    }

    /// Write a valid OpenSSH `known_hosts` entry for this loopback server into `path`.
    pub fn write_known_hosts_entry(&self, path: &Path) -> Result<(), String> {
        let key_str = self
            .host_public_key
            .to_openssh()
            .map_err(|e| format!("format openssh pubkey failed: {e}"))?;
        let host_ip = self.addr.ip();
        let line = format!("[{host_ip}]:{} {key_str}\n", self.addr.port());
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("open known_hosts failed: {e}"))?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("write known_hosts failed: {e}"))
    }

    /// Build a ready-to-connect [`SshConfig`] targeting this loopback server using an isolated
    /// `known_hosts` file so `~/.ssh/known_hosts` is never touched.
    pub fn ssh_config(&self, known_hosts_path: PathBuf) -> SshConfig {
        let auth = match &self.password {
            Some(pw) => SshAuth::password(pw.clone()),
            None => SshAuth::Agent,
        };
        SshConfig {
            host: self.addr.ip().to_string(),
            port: self.addr.port(),
            username: self.username.clone(),
            auth,
            host_key_policy: HostKeyPolicy::Strict,
            term: "xterm-256color".to_string(),
            size: SessionSize::new(100, 30),
            keepalive_interval_secs: 0,
            forward_agent: false,
            preferred_key_fingerprint: None,
            private_key_pem: None,
            jump_host: None,
            proxy: None,
            env_vars: Vec::new(),
            startup_command: None,
            tunnel_only: false,
            known_hosts_path: Some(known_hosts_path),
            agent_socket_override: None,
        }
    }

    /// Abruptly disconnect all currently connected client SSH transports while keeping
    /// the server listening for automatic reconnections (simulates a network drop).
    pub async fn disconnect_all_clients(&self) {
        let handles: Vec<server::Handle> = {
            let mut guard = self.active_sessions.lock();
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h
                .disconnect(
                    russh::Disconnect::ConnectionLost,
                    "simulated transport drop".to_string(),
                    "en".to_string(),
                )
                .await;
        }
    }

    /// Stop the server cleanly.
    pub fn shutdown(&self) {
        self.handle.shutdown("loopback shutdown".to_string());
    }
}

impl Drop for LoopbackSshServer {
    fn drop(&mut self) {
        self.handle.shutdown("loopback dropped".to_string());
        self.task.abort();
        if self.owns_sftp_root {
            let _ = fs::remove_dir_all(&self.sftp_root);
        }
    }
}

struct SharedServerState {
    username: String,
    password: Option<String>,
    authorized_public_keys: Vec<PublicKey>,
    mfa_challenge: Option<(String, String)>,
    sftp_root: PathBuf,
    allow_sftp: bool,
    allow_direct_tcpip: bool,
    allow_tcpip_forward: bool,
    probe_unsolicited_channels: bool,
    banner: Option<String>,
    sftp_max_read_chunk: Option<usize>,
    sftp_advertise_posix_rename: bool,
    sftp_drop_once_after_reads: Option<u64>,
    sftp_drop_once_after_writes: Option<u64>,
    sftp_reorder_replies: bool,
    sftp_rtt_delay: Option<Duration>,
    sftp_read_drop_fired: AtomicBool,
    sftp_write_drop_fired: AtomicBool,
    active_sessions: Arc<Mutex<Vec<server::Handle>>>,
    telemetry: Arc<Mutex<LoopbackServerTelemetry>>,
}

struct LoopbackServerFactory {
    shared: Arc<SharedServerState>,
}

impl Server for LoopbackServerFactory {
    type Handler = LoopbackClientHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        LoopbackClientHandler {
            shared: Arc::clone(&self.shared),
            mfa_prompt_sent: false,
            shell_lines: HashMap::new(),
            sftp_channels: HashMap::new(),
            scp_channels: HashMap::new(),
            remote_forwards: HashMap::new(),
        }
    }
}

enum ScpChannelState {
    /// `scp -t <target>` sink waiting for `C<mode> <size> <name>\n`, then exact payload + trailing 0x00.
    SinkHeader { target: PathBuf, rx: Vec<u8> },
    SinkData { target: PathBuf, remaining: usize, buf: Vec<u8> },
    SinkFinalAck { target: PathBuf, buf: Vec<u8> },
    /// `scp -f <source>` source waiting for client 0x00 ready bytes.
    SourceReady { name: String, data: Vec<u8>, stage: u8 },
}

struct LoopbackClientHandler {
    shared: Arc<SharedServerState>,
    mfa_prompt_sent: bool,
    shell_lines: HashMap<ChannelId, Vec<u8>>,
    sftp_channels: HashMap<ChannelId, SftpConnectionState>,
    scp_channels: HashMap<ChannelId, ScpChannelState>,
    remote_forwards: HashMap<(String, u32), tokio::task::JoinHandle<()>>,
}

impl Drop for LoopbackClientHandler {
    fn drop(&mut self) {
        for (_, task) in self.remote_forwards.drain() {
            task.abort();
        }
    }
}

impl Handler for LoopbackClientHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.shared.banner.clone())
    }

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        let mut methods = MethodSet::empty();
        if !self.shared.authorized_public_keys.is_empty() {
            methods.push(MethodKind::PublicKey);
        }
        if self.shared.password.is_some() {
            methods.push(MethodKind::Password);
        }
        if self.shared.mfa_challenge.is_some() {
            methods.push(MethodKind::KeyboardInteractive);
        }
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.shared.username
            && self
                .shared
                .authorized_public_keys
                .iter()
                .any(|k| k.key_data() == offer.public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        verified: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.shared.username
            && self
                .shared
                .authorized_public_keys
                .iter()
                .any(|k| k.key_data() == verified.public_key.key_data())
        {
            if self.shared.mfa_challenge.is_some() {
                let mut next = MethodSet::empty();
                next.push(MethodKind::KeyboardInteractive);
                Ok(Auth::Reject {
                    proceed_with_methods: Some(next),
                    partial_success: true,
                })
            } else {
                Ok(Auth::Accept)
            }
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.shared.username
            && self.shared.password.as_deref() == Some(password)
        {
            if self.shared.mfa_challenge.is_some() {
                let mut next = MethodSet::empty();
                next.push(MethodKind::KeyboardInteractive);
                Ok(Auth::Reject {
                    proceed_with_methods: Some(next),
                    partial_success: true,
                })
            } else {
                Ok(Auth::Accept)
            }
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some((ref prompt_text, ref expected_answer)) = self.shared.mfa_challenge else {
            return Ok(Auth::UnsupportedMethod);
        };
        if user != self.shared.username {
            return Ok(Auth::reject());
        }
        if !self.mfa_prompt_sent {
            self.mfa_prompt_sent = true;
            return Ok(Auth::Partial {
                name: Cow::Borrowed("Loopback MFA"),
                instructions: Cow::Borrowed("Enter the test verification code"),
                prompts: Cow::Owned(vec![(Cow::Owned(prompt_text.clone()), false)]),
            });
        }
        if let Some(mut resp) = response {
            let first = resp
                .next()
                .map(|b| String::from_utf8_lossy(b.as_ref()).into_owned())
                .unwrap_or_default();
            if first == *expected_answer {
                return Ok(Auth::Accept);
            }
        }
        Ok(Auth::reject())
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        self.shared.telemetry.lock().auth_success_count += 1;
        self.shared.active_sessions.lock().push(session.handle());
        if self.shared.probe_unsolicited_channels {
            let handle = session.handle();
            let telemetry = Arc::clone(&self.shared.telemetry);
            tokio::spawn(async move {
                // Attempt unsolicited server-initiated channels; Fjord must reject all of them.
                let x11_res = handle.channel_open_x11("127.0.0.1", 6000).await;
                record_unsolicited(&telemetry, "x11", x11_res.is_ok());

                let dt_res = handle
                    .channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 12345)
                    .await;
                record_unsolicited(&telemetry, "direct-tcpip", dt_res.is_ok());

                let sl_res = handle
                    .channel_open_forwarded_streamlocal("/tmp/unsolicited.sock")
                    .await;
                record_unsolicited(&telemetry, "forwarded-streamlocal", sl_res.is_ok());
            });
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Drop `Channel<Msg>` immediately because session I/O is handled via `Handler::data`.
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.shared.allow_direct_tcpip || !is_loopback_target(host_to_connect) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let target = format!("{host_to_connect}:{port_to_connect}");
        let Ok(mut upstream) = TcpStream::connect(&target).await else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        let _ = upstream.set_nodelay(true);
        self.shared.telemetry.lock().direct_tcpip_opens += 1;
        reply.accept().await;
        let mut ssh_stream = channel.into_stream();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut upstream).await;
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .telemetry
            .lock()
            .received_resizes
            .push((col_width, row_height, pix_width, pix_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .telemetry
            .lock()
            .received_env
            .push((variable_name.to_string(), variable_value.to_string()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .telemetry
            .lock()
            .received_resizes
            .push((col_width, row_height, pix_width, pix_height));
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let name = format!("{signal:?}");
        self.shared.telemetry.lock().received_signals.push(name.clone());
        let _ = session.data(channel, format!("SIGNAL:{name}\r\n"));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.shell_lines.insert(channel, Vec::new());
        session.data(channel, "READY\r\n")?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_string();
        self.shared.telemetry.lock().exec_commands.push(cmd.clone());

        // Support in-process SCP sink (`scp -t <path>`) and source (`scp -f <path>`) for
        // deterministic loopback SCP & SFTP->SCP fallback testing.
        if let Some(raw_target) = cmd.strip_prefix("scp -t ") {
            let unquoted = raw_target.trim().trim_matches('\'').replace("'\\''", "'");
            let rel = unquoted.trim_start_matches('/');
            let full = self.shared.sftp_root.join(rel);
            session.channel_success(channel)?;
            self.scp_channels.insert(
                channel,
                ScpChannelState::SinkHeader {
                    target: full,
                    rx: Vec::new(),
                },
            );
            session.data(channel, vec![0x00])?;
            return Ok(());
        }
        if let Some(raw_source) = cmd.strip_prefix("scp -f ") {
            let unquoted = raw_source.trim().trim_matches('\'').replace("'\\''", "'");
            let rel = unquoted.trim_start_matches('/');
            let full = self.shared.sftp_root.join(rel);
            session.channel_success(channel)?;
            match fs::read(&full) {
                Ok(bytes) => {
                    let name = full
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file")
                        .to_string();
                    self.scp_channels.insert(
                        channel,
                        ScpChannelState::SourceReady {
                            name,
                            data: bytes,
                            stage: 0,
                        },
                    );
                }
                Err(err) => {
                    let mut msg = vec![0x01];
                    msg.extend_from_slice(format!("scp: {err}\n").as_bytes());
                    session.data(channel, msg)?;
                    session.exit_status_request(channel, 1)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                }
            }
            return Ok(());
        }
        if cmd.contains("LC_ALL=C ls -la") {
            session.channel_success(channel)?;
            let mut out = String::from("/\n");
            if let Ok(rd) = fs::read_dir(&self.shared.sftp_root) {
                for entry in rd.flatten() {
                    if let Ok(meta) = entry.metadata() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let kind = if meta.is_dir() { "drwxr-xr-x" } else { "-rw-r--r--" };
                        out.push_str(&format!(
                            "{kind} 1 probe probe {} Dec 27 14:00 {name}\n",
                            meta.len()
                        ));
                    }
                }
            }
            session.data(channel, out.into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        session.channel_success(channel)?;
        let (output, code) = self.eval_shell_command(&cmd);
        if !output.is_empty() {
            session.data(channel, output)?;
        }
        session.exit_status_request(channel, code)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" || !self.shared.allow_sftp {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.sftp_channels.insert(
            channel,
            SftpConnectionState::new(
                self.shared.sftp_root.clone(),
                self.shared.sftp_max_read_chunk,
                self.shared.sftp_advertise_posix_rename,
            ),
        );
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(mut state) = self.scp_channels.remove(&channel) {
            let mut slice = data;
            while !slice.is_empty() || matches!(state, ScpChannelState::SourceReady { stage: 0, .. }) {
                match state {
                    ScpChannelState::SinkHeader { target, mut rx } => {
                        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                            rx.extend_from_slice(&slice[..nl]);
                            slice = &slice[nl + 1..];
                            let line = String::from_utf8_lossy(&rx).into_owned();
                            let parts: Vec<&str> = line.splitn(3, ' ').collect();
                            let size = parts.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
                            session.data(channel, vec![0x00])?;
                            state = if size == 0 {
                                ScpChannelState::SinkFinalAck { target, buf: Vec::new() }
                            } else {
                                ScpChannelState::SinkData {
                                    target,
                                    remaining: size,
                                    buf: Vec::with_capacity(size),
                                }
                            };
                        } else {
                            rx.extend_from_slice(slice);
                            slice = &[];
                            state = ScpChannelState::SinkHeader { target, rx };
                        }
                    }
                    ScpChannelState::SinkData { target, remaining, mut buf } => {
                        let take = remaining.min(slice.len());
                        buf.extend_from_slice(&slice[..take]);
                        slice = &slice[take..];
                        let rem = remaining - take;
                        state = if rem == 0 {
                            ScpChannelState::SinkFinalAck { target, buf }
                        } else {
                            ScpChannelState::SinkData { target, remaining: rem, buf }
                        };
                    }
                    ScpChannelState::SinkFinalAck { target, buf } => {
                        if let Some(parent) = target.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        let _ = fs::write(&target, &buf);
                        session.data(channel, vec![0x00])?;
                        session.exit_status_request(channel, 0)?;
                        session.eof(channel)?;
                        session.close(channel)?;
                        return Ok(());
                    }
                    ScpChannelState::SourceReady { name, data: file_bytes, stage } => {
                        if slice.is_empty() {
                            state = ScpChannelState::SourceReady { name, data: file_bytes, stage };
                            break;
                        }
                        slice = &slice[1..];
                        match stage {
                            0 => {
                                let hdr = format!("C0644 {} {name}\n", file_bytes.len());
                                session.data(channel, hdr.into_bytes())?;
                                state = ScpChannelState::SourceReady {
                                    name,
                                    data: file_bytes,
                                    stage: 1,
                                };
                            }
                            1 => {
                                for chunk in file_bytes.chunks(16 * 1024) {
                                    session.data(channel, chunk.to_vec())?;
                                }
                                session.data(channel, vec![0x00])?;
                                state = ScpChannelState::SourceReady {
                                    name,
                                    data: Vec::new(),
                                    stage: 2,
                                };
                            }
                            _ => {
                                session.exit_status_request(channel, 0)?;
                                session.eof(channel)?;
                                session.close(channel)?;
                                return Ok(());
                            }
                        }
                    }
                }
            }
            self.scp_channels.insert(channel, state);
            return Ok(());
        }

        if let Some(sftp) = self.sftp_channels.get_mut(&channel) {
            sftp.rx_buf.extend_from_slice(data);
            let mut responses = Vec::new();
            let mut processed = 0u64;
            let mut trigger_drop = false;
            while sftp.rx_buf.len() >= 4 {
                let pkt_len = u32::from_be_bytes([
                    sftp.rx_buf[0],
                    sftp.rx_buf[1],
                    sftp.rx_buf[2],
                    sftp.rx_buf[3],
                ]) as usize;
                if sftp.rx_buf.len() < 4 + pkt_len {
                    break;
                }
                let packet: Vec<u8> = sftp.rx_buf.drain(..4 + pkt_len).skip(4).collect();
                processed += 1;
                if let Some(resp) = sftp.handle_packet(&packet) {
                    responses.push(resp);
                }
                if let Some(limit) = self.shared.sftp_drop_once_after_reads
                    && sftp.read_ops >= limit
                    && self
                        .shared
                        .sftp_read_drop_fired
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    trigger_drop = true;
                    break;
                }
                if let Some(limit) = self.shared.sftp_drop_once_after_writes
                    && sftp.write_ops >= limit
                    && self
                        .shared
                        .sftp_write_drop_fired
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    trigger_drop = true;
                    break;
                }
            }
            if processed > 0 {
                self.shared.telemetry.lock().sftp_requests += processed;
            }
            if self.shared.sftp_reorder_replies && responses.len() >= 2 {
                responses.reverse();
            }
            if let Some(delay) = self.shared.sftp_rtt_delay
                && !responses.is_empty()
            {
                let mut combined = Vec::new();
                for resp in responses {
                    combined.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                    combined.extend_from_slice(&resp);
                }
                let handle = session.handle();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = handle.data(channel, combined).await;
                });
            } else {
                for resp in responses {
                    let mut framed = Vec::with_capacity(4 + resp.len());
                    framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                    framed.extend_from_slice(&resp);
                    session.data(channel, framed)?;
                }
            }
            if trigger_drop {
                let _ = session.disconnect(
                    Disconnect::ConnectionLost,
                    "injected mid-transfer SFTP drop",
                    "en",
                );
            }
            return Ok(());
        }

        if let Some(buf) = self.shell_lines.get_mut(&channel) {
            buf.extend_from_slice(data);
            let mut pending_lines = Vec::new();
            while let Some(pos) = buf.iter().position(|&b| b == b'\n' || b == b'\r') {
                let line = String::from_utf8_lossy(&buf[..pos]).trim().to_string();
                let mut drain_to = pos + 1;
                if drain_to < buf.len() && buf[pos] == b'\r' && buf[drain_to] == b'\n' {
                    drain_to += 1;
                }
                buf.drain(..drain_to);
                if !line.is_empty() {
                    pending_lines.push(line);
                }
            }
            for line in pending_lines {
                if let Some(rest) = line.strip_prefix("exit") {
                    let code = rest.trim().parse::<u32>().unwrap_or(0);
                    session.exit_status_request(channel, code)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(());
                }
                if line == "kill-term" {
                    session.exit_signal_request(
                        channel,
                        Sig::TERM,
                        false,
                        "terminated by loopback test",
                        "en",
                    )?;
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(());
                }
                let (out, _) = self.eval_shell_command(&line);
                if !out.is_empty() {
                    session.data(channel, out)?;
                }
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_lines.remove(&channel);
        self.sftp_channels.remove(&channel);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if !self.shared.allow_tcpip_forward || !is_loopback_target(address) {
            return Ok(false);
        }
        let bind_addr = format!("127.0.0.1:{}", *port);
        let Ok(listener) = TcpListener::bind(&bind_addr).await else {
            return Ok(false);
        };
        let Ok(actual) = listener.local_addr() else {
            return Ok(false);
        };
        let actual_port = actual.port() as u32;
        *port = actual_port;

        let bind_host = address.to_string();
        self.shared
            .telemetry
            .lock()
            .tcpip_forwards
            .push((bind_host.clone(), actual_port));

        let handle = session.handle();
        let connected_address = bind_host.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, peer)) = listener.accept().await else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let h = handle.clone();
                let addr = connected_address.clone();
                tokio::spawn(async move {
                    if let Ok(ch) = h
                        .channel_open_forwarded_tcpip(
                            addr,
                            actual_port,
                            peer.ip().to_string(),
                            peer.port() as u32,
                        )
                        .await
                    {
                        let mut ssh_stream = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
                    }
                });
            }
        });
        self.remote_forwards.insert((bind_host, actual_port), task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if let Some(task) = self.remote_forwards.remove(&(address.to_string(), port)) {
            task.abort();
            return Ok(true);
        }
        Ok(false)
    }
}

impl LoopbackClientHandler {
    fn eval_shell_command(&self, cmd: &str) -> (String, u32) {
        if cmd == "ping" {
            return ("PONG\r\n".to_string(), 0);
        }
        if cmd == "env" {
            let envs = self.shared.telemetry.lock().received_env.clone();
            let mut out = String::new();
            for (k, v) in envs {
                out.push_str(&format!("{k}={v}\r\n"));
            }
            out.push_str("ENV_DONE\r\n");
            return (out, 0);
        }
        if cmd == "vt-probe" {
            // Exercises DEC 2026 sync output, OSC 133 prompt marks, SGR truecolor, and UTF-8.
            let payload = "\x1b[?2026h\x1b]133;A\x07\x1b[38;2;80;200;120mVT_PROBE_OK ÅÄÖ\x1b[0m\x1b]133;D;0\x07\x1b[?2026l\r\n";
            return (payload.to_string(), 0);
        }
        if let Some(rest) = cmd.strip_prefix("echo ") {
            return (format!("{rest}\r\n"), 0);
        }
        (format!("UNKNOWN:{cmd}\r\n"), 0)
    }
}

fn record_unsolicited(
    telemetry: &Arc<Mutex<LoopbackServerTelemetry>>,
    kind: &'static str,
    accepted: bool,
) {
    let mut guard = telemetry.lock();
    if accepted {
        guard.unsolicited_channels_accepted.push(kind);
    } else {
        guard.unsolicited_channels_rejected.push(kind);
    }
}

fn is_loopback_target(host: &str) -> bool {
    let trimmed = host.trim();
    trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.eq_ignore_ascii_case("localhost")
}

// ============================================================================
// Minimal RFC-compliant SFTP v3 server (draft-ietf-secsh-filexfer-02 + posix-rename)
// ============================================================================

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;
const SSH_FXP_EXTENDED: u8 = 200;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_FAILURE: u32 = 4;
const SSH_FX_OP_UNSUPPORTED: u32 = 8;

const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;
const SSH_FXF_EXCL: u32 = 0x0000_0020;

const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;

enum SftpHandle {
    File(File),
    Dir {
        entries: Vec<(String, PathBuf)>,
        sent: bool,
    },
}

struct SftpConnectionState {
    root: PathBuf,
    max_read_chunk: Option<usize>,
    advertise_posix_rename: bool,
    read_ops: u64,
    write_ops: u64,
    rx_buf: Vec<u8>,
    next_handle: u64,
    handles: HashMap<String, SftpHandle>,
}

impl SftpConnectionState {
    fn new(root: PathBuf, max_read_chunk: Option<usize>, advertise_posix_rename: bool) -> Self {
        Self {
            root,
            max_read_chunk,
            advertise_posix_rename,
            read_ops: 0,
            write_ops: 0,
            rx_buf: Vec::new(),
            next_handle: 1,
            handles: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self, handle: SftpHandle) -> String {
        let id = format!("h{}", self.next_handle);
        self.next_handle += 1;
        self.handles.insert(id.clone(), handle);
        id
    }

    fn resolve_path(&self, raw: &str) -> Result<(String, PathBuf), u32> {
        let trimmed = raw.trim();
        let mut rel = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    rel.pop();
                }
                Component::Normal(seg) => rel.push(seg),
                Component::Prefix(_) => return Err(SSH_FX_FAILURE),
            }
        }
        let mut virtual_path = String::from("/");
        let mut first = true;
        for seg in rel.iter() {
            if !first {
                virtual_path.push('/');
            }
            virtual_path.push_str(&seg.to_string_lossy());
            first = false;
        }
        Ok((virtual_path, self.root.join(&rel)))
    }

    fn handle_packet(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let mut r = PacketReader::new(pkt);
        let op = r.read_u8()?;
        if op == SSH_FXP_INIT {
            let mut w = PacketWriter::new(SSH_FXP_VERSION);
            w.write_u32(3);
            if self.advertise_posix_rename {
                w.write_str("posix-rename@openssh.com");
                w.write_str("1");
            }
            return Some(w.into_bytes());
        }
        let id = r.read_u32()?;
        match op {
            SSH_FXP_REALPATH => {
                let raw = r.read_string().unwrap_or_default();
                match self.resolve_path(&raw) {
                    Ok((vpath, real)) => {
                        let mut w = PacketWriter::new(SSH_FXP_NAME);
                        w.write_u32(id);
                        w.write_u32(1);
                        w.write_str(&vpath);
                        w.write_str(&vpath);
                        write_attrs_for_path(&mut w, &real, true);
                        Some(w.into_bytes())
                    }
                    Err(code) => Some(status_packet(id, code, "invalid path")),
                }
            }
            SSH_FXP_STAT | SSH_FXP_LSTAT => {
                let raw = r.read_string().unwrap_or_default();
                let follow = op == SSH_FXP_STAT;
                match self.resolve_path(&raw) {
                    Ok((_, real)) => {
                        let meta = if follow {
                            fs::metadata(&real)
                        } else {
                            fs::symlink_metadata(&real)
                        };
                        match meta {
                            Ok(m) => {
                                let mut w = PacketWriter::new(SSH_FXP_ATTRS);
                                w.write_u32(id);
                                write_attrs_from_meta(&mut w, &m);
                                Some(w.into_bytes())
                            }
                            Err(_) => Some(status_packet(id, SSH_FX_NO_SUCH_FILE, "not found")),
                        }
                    }
                    Err(code) => Some(status_packet(id, code, "invalid path")),
                }
            }
            SSH_FXP_OPENDIR => {
                let raw = r.read_string().unwrap_or_default();
                let Ok((_, real)) = self.resolve_path(&raw) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                let Ok(rd) = fs::read_dir(&real) else {
                    return Some(status_packet(id, SSH_FX_NO_SUCH_FILE, "opendir failed"));
                };
                let mut entries = Vec::new();
                for entry in rd.flatten() {
                    entries.push((
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                    ));
                }
                let hid = self.alloc_handle(SftpHandle::Dir {
                    entries,
                    sent: false,
                });
                let mut w = PacketWriter::new(SSH_FXP_HANDLE);
                w.write_u32(id);
                w.write_str(&hid);
                Some(w.into_bytes())
            }
            SSH_FXP_READDIR => {
                let hid = r.read_string().unwrap_or_default();
                let Some(SftpHandle::Dir { entries, sent }) = self.handles.get_mut(&hid) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "bad dir handle"));
                };
                if *sent || entries.is_empty() {
                    *sent = true;
                    return Some(status_packet(id, SSH_FX_EOF, "eof"));
                }
                *sent = true;
                let mut w = PacketWriter::new(SSH_FXP_NAME);
                w.write_u32(id);
                w.write_u32(entries.len() as u32);
                for (name, path) in entries.iter() {
                    w.write_str(name);
                    w.write_str(name);
                    write_attrs_for_path(&mut w, path, false);
                }
                Some(w.into_bytes())
            }
            SSH_FXP_OPEN => {
                let raw = r.read_string().unwrap_or_default();
                let pflags = r.read_u32().unwrap_or(0);
                let Ok((_, real)) = self.resolve_path(&raw) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                let mut opts = OpenOptions::new();
                opts.read((pflags & SSH_FXF_READ) != 0 || (pflags & SSH_FXF_WRITE) == 0);
                opts.write((pflags & SSH_FXF_WRITE) != 0);
                if (pflags & SSH_FXF_EXCL) != 0 && (pflags & SSH_FXF_CREAT) != 0 {
                    opts.create_new(true);
                } else {
                    opts.create((pflags & SSH_FXF_CREAT) != 0);
                }
                opts.truncate((pflags & SSH_FXF_TRUNC) != 0);
                match opts.open(&real) {
                    Ok(file) => {
                        let hid = self.alloc_handle(SftpHandle::File(file));
                        let mut w = PacketWriter::new(SSH_FXP_HANDLE);
                        w.write_u32(id);
                        w.write_str(&hid);
                        Some(w.into_bytes())
                    }
                    Err(e) => {
                        let code = if e.kind() == std::io::ErrorKind::NotFound {
                            SSH_FX_NO_SUCH_FILE
                        } else {
                            SSH_FX_FAILURE
                        };
                        Some(status_packet(id, code, &e.to_string()))
                    }
                }
            }
            SSH_FXP_READ => {
                self.read_ops += 1;
                let hid = r.read_string().unwrap_or_default();
                let offset = r.read_u64().unwrap_or(0);
                let mut len = r.read_u32().unwrap_or(0).min(256 * 1024) as usize;
                if let Some(cap) = self.max_read_chunk {
                    len = len.min(cap.max(1));
                }
                let Some(SftpHandle::File(file)) = self.handles.get_mut(&hid) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "bad file handle"));
                };
                if file.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(status_packet(id, SSH_FX_FAILURE, "seek failed"));
                }
                let mut buf = vec![0u8; len];
                match file.read(&mut buf) {
                    Ok(0) => Some(status_packet(id, SSH_FX_EOF, "eof")),
                    Ok(n) => {
                        let mut w = PacketWriter::new(SSH_FXP_DATA);
                        w.write_u32(id);
                        w.write_bytes(&buf[..n]);
                        Some(w.into_bytes())
                    }
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_WRITE => {
                self.write_ops += 1;
                let hid = r.read_string().unwrap_or_default();
                let offset = r.read_u64().unwrap_or(0);
                let data = r.read_bytes().unwrap_or_default();
                let Some(SftpHandle::File(file)) = self.handles.get_mut(&hid) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "bad file handle"));
                };
                if file.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(status_packet(id, SSH_FX_FAILURE, "seek failed"));
                }
                match file.write_all(&data) {
                    Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_CLOSE => {
                let hid = r.read_string().unwrap_or_default();
                self.handles.remove(&hid);
                Some(status_packet(id, SSH_FX_OK, "ok"))
            }
            SSH_FXP_SETSTAT => Some(status_packet(id, SSH_FX_OK, "ok")),
            SSH_FXP_MKDIR => {
                let raw = r.read_string().unwrap_or_default();
                let Ok((_, real)) = self.resolve_path(&raw) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                match fs::create_dir(&real) {
                    Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_RMDIR => {
                let raw = r.read_string().unwrap_or_default();
                let Ok((_, real)) = self.resolve_path(&raw) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                match fs::remove_dir(&real) {
                    Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_REMOVE => {
                let raw = r.read_string().unwrap_or_default();
                let Ok((_, real)) = self.resolve_path(&raw) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                match fs::remove_file(&real) {
                    Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_RENAME => {
                let old_raw = r.read_string().unwrap_or_default();
                let new_raw = r.read_string().unwrap_or_default();
                let (Ok((_, old_real)), Ok((_, new_real))) =
                    (self.resolve_path(&old_raw), self.resolve_path(&new_raw))
                else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                };
                if new_real.exists() {
                    return Some(status_packet(id, SSH_FX_FAILURE, "target exists"));
                }
                match fs::rename(&old_real, &new_real) {
                    Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                    Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                }
            }
            SSH_FXP_EXTENDED => {
                let ext = r.read_string().unwrap_or_default();
                if ext == "posix-rename@openssh.com" && self.advertise_posix_rename {
                    let old_raw = r.read_string().unwrap_or_default();
                    let new_raw = r.read_string().unwrap_or_default();
                    let (Ok((_, old_real)), Ok((_, new_real))) =
                        (self.resolve_path(&old_raw), self.resolve_path(&new_raw))
                    else {
                        return Some(status_packet(id, SSH_FX_FAILURE, "invalid path"));
                    };
                    match fs::rename(&old_real, &new_real) {
                        Ok(()) => Some(status_packet(id, SSH_FX_OK, "ok")),
                        Err(e) => Some(status_packet(id, SSH_FX_FAILURE, &e.to_string())),
                    }
                } else {
                    Some(status_packet(id, SSH_FX_OP_UNSUPPORTED, "unsupported ext"))
                }
            }
            _ => Some(status_packet(id, SSH_FX_OP_UNSUPPORTED, "unsupported op")),
        }
    }
}

fn write_attrs_for_path(w: &mut PacketWriter, path: &Path, follow: bool) {
    let meta = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    if let Ok(m) = meta {
        write_attrs_from_meta(w, &m);
    } else {
        w.write_u32(0);
    }
}

fn write_attrs_from_meta(w: &mut PacketWriter, m: &fs::Metadata) {
    let flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME;
    w.write_u32(flags);
    w.write_u64(m.len());
    let mode: u32 = if m.file_type().is_symlink() {
        0o120_777
    } else if m.is_dir() {
        0o040_755
    } else {
        0o100_644
    };
    w.write_u32(mode);
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    w.write_u32(mtime);
    w.write_u32(mtime);
}

fn status_packet(id: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut w = PacketWriter::new(SSH_FXP_STATUS);
    w.write_u32(id);
    w.write_u32(code);
    w.write_str(msg);
    w.write_str("en");
    w.into_bytes()
}

struct PacketReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.read_u32()? as usize;
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(s.to_vec())
    }

    fn read_string(&mut self) -> Option<String> {
        let bytes = self.read_bytes()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

struct PacketWriter {
    buf: Vec<u8>,
}

impl PacketWriter {
    fn new(op: u8) -> Self {
        Self { buf: vec![op] }
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bytes(&mut self, b: &[u8]) {
        self.write_u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

// ============================================================================
// Loopback TCP Echo Server, HTTP CONNECT Proxy (RFC 9110), SOCKS5 Proxy (RFC 1928)
// ============================================================================

/// Ephemeral loopback TCP echo server (`127.0.0.1:0`) for port-forwarding tests.
pub struct LoopbackEchoServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackEchoServer {
    pub async fn start() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind echo server failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("echo local_addr failed: {e}"))?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for LoopbackEchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Ephemeral loopback HTTP CONNECT proxy (RFC 9110 §9.3.6) for testing `SshProxyKind::HttpConnect`.
pub struct LoopbackHttpProxy {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackHttpProxy {
    pub async fn start(expected_auth: Option<(String, String)>) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind HTTP proxy failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("HTTP proxy local_addr failed: {e}"))?;
        let expected_header = expected_auth.map(|(u, p)| {
            let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            format!("Basic {encoded}")
        });

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let expected = expected_header.clone();
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(512);
                    let mut byte = [0u8; 1];
                    while req_buf.len() < 8192 {
                        match client.read(&mut byte).await {
                            Ok(1) => {
                                req_buf.push(byte[0]);
                                if req_buf.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                            _ => return,
                        }
                    }
                    let req = String::from_utf8_lossy(&req_buf);
                    let mut lines = req.lines();
                    let Some(first) = lines.next() else {
                        return;
                    };
                    let parts: Vec<&str> = first.split_whitespace().collect();
                    if parts.len() < 2 || parts[0] != "CONNECT" {
                        let _ = client
                            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                            .await;
                        return;
                    }
                    if let Some(ref want) = expected {
                        let authed = lines.any(|l| {
                            l.split_once(':').is_some_and(|(k, v)| {
                                k.eq_ignore_ascii_case("Proxy-Authorization") && v.trim() == want
                            })
                        });
                        if !authed {
                            let _ = client
                                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                                .await;
                            return;
                        }
                    }
                    let authority = parts[1];
                    let host = authority
                        .rsplit_once(':')
                        .map(|(h, _)| h.trim_matches(['[', ']']))
                        .unwrap_or("");
                    if !is_loopback_target(host) {
                        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                        return;
                    }
                    let Ok(mut upstream) = TcpStream::connect(authority).await else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for LoopbackHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Ephemeral loopback SOCKS5 proxy (RFC 1928 + RFC 1929) for testing `SshProxyKind::Socks5`.
pub struct LoopbackSocks5Proxy {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackSocks5Proxy {
    pub async fn start(expected_auth: Option<(String, String)>) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind SOCKS5 proxy failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("SOCKS5 proxy local_addr failed: {e}"))?;

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let expected = expected_auth.clone();
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if let Some((ref want_u, ref want_p)) = expected {
                        if !methods.contains(&0x02) {
                            let _ = client.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        if client.write_all(&[0x05, 0x02]).await.is_err() {
                            return;
                        }
                        let mut ver_ulen = [0u8; 2];
                        if client.read_exact(&mut ver_ulen).await.is_err() || ver_ulen[0] != 0x01 {
                            return;
                        }
                        let mut ubuf = vec![0u8; ver_ulen[1] as usize];
                        if client.read_exact(&mut ubuf).await.is_err() {
                            return;
                        }
                        let mut plen = [0u8; 1];
                        if client.read_exact(&mut plen).await.is_err() {
                            return;
                        }
                        let mut pbuf = vec![0u8; plen[0] as usize];
                        if client.read_exact(&mut pbuf).await.is_err() {
                            return;
                        }
                        let ok = ubuf == want_u.as_bytes() && pbuf == want_p.as_bytes();
                        let _ = client.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await;
                        if !ok {
                            return;
                        }
                    } else {
                        if !methods.contains(&0x00) {
                            let _ = client.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        if client.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                    }

                    let mut req = [0u8; 4];
                    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
                        return;
                    }
                    let host = match req[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            std::net::Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut name = vec![0u8; len[0] as usize];
                            if client.read_exact(&mut name).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&name).into_owned()
                        }
                        0x04 => {
                            let mut ip = [0u8; 16];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            std::net::Ipv6Addr::from(ip).to_string()
                        }
                        _ => return,
                    };
                    let mut port_b = [0u8; 2];
                    if client.read_exact(&mut port_b).await.is_err() {
                        return;
                    }
                    let port = u16::from_be_bytes(port_b);
                    if !is_loopback_target(&host) {
                        let _ = client
                            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }
                    let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await else {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    };
                    let _ = client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for LoopbackSocks5Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Loopback TCP proxy that forwards traffic transparently until [`Self::freeze`] is called,
/// after which it holds both sockets open without forwarding any bytes (simulating a silent
/// network blackhole to verify SSH `keepalive@openssh.com` dead-link detection).
pub struct LoopbackBlackholeProxy {
    addr: SocketAddr,
    frozen: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackBlackholeProxy {
    pub async fn start(upstream: SocketAddr) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind blackhole proxy failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("blackhole proxy local_addr failed: {e}"))?;
        let frozen = Arc::new(AtomicBool::new(false));
        let frozen_flag = Arc::clone(&frozen);

        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let _ = client.set_nodelay(true);
                let frozen_c = Arc::clone(&frozen_flag);
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = server.set_nodelay(true);
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let f1 = Arc::clone(&frozen_c);
                    let c2s = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = cr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if f1.load(Ordering::Acquire) {
                                // Hold connection open silently without forwarding bytes.
                                std::future::pending::<()>().await;
                            }
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let f2 = Arc::clone(&frozen_c);
                    let s2c = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if f2.load(Ordering::Acquire) {
                                std::future::pending::<()>().await;
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let _ = tokio::join!(c2s, s2c);
                });
            }
        });

        Ok(Self { addr, frozen, task })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Silently stall all further traffic while keeping TCP sockets open.
    pub fn freeze(&self) {
        self.frozen.store(true, Ordering::Release);
    }
}

impl Drop for LoopbackBlackholeProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// In-process Unix domain socket SSH agent (`draft-miller-ssh-agent`) serving ephemeral
/// in-memory keys with real Ed25519 signing for RFC 4252 §7 `publickey` auth probes.
#[cfg(unix)]
pub struct LoopbackSshAgent {
    dir: PathBuf,
    sock_path: PathBuf,
    signed_fingerprints: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
impl LoopbackSshAgent {
    pub async fn start(keys: Vec<(PrivateKey, String)>) -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use tokio::net::UnixListener;

        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fjord-agent-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create temp agent dir failed: {e}"))?;
        let sock_path = dir.join("agent.sock");

        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("bind loopback SSH agent socket failed: {e}"))?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod loopback SSH agent socket failed: {e}"))?;

        let keys = Arc::new(keys);
        let signed_fingerprints = Arc::new(Mutex::new(Vec::new()));
        let signed_ref = Arc::clone(&signed_fingerprints);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let keys = Arc::clone(&keys);
                let signed = Arc::clone(&signed_ref);
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 || len > 256 * 1024 {
                            break;
                        }
                        let mut req = vec![0u8; len];
                        if stream.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let resp = handle_agent_request(&req, &keys, &signed);
                        let resp_len = (resp.len() as u32).to_be_bytes();
                        if stream.write_all(&resp_len).await.is_err()
                            || stream.write_all(&resp).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        Ok(Self {
            dir,
            sock_path,
            signed_fingerprints,
            task,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn signed_fingerprints(&self) -> Vec<String> {
        self.signed_fingerprints.lock().clone()
    }
}

#[cfg(unix)]
impl Drop for LoopbackSshAgent {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn handle_agent_request(
    req: &[u8],
    keys: &[(PrivateKey, String)],
    signed: &Mutex<Vec<String>>,
) -> Vec<u8> {
    use russh::keys::HashAlg;
    use russh::keys::signature::Signer;
    use russh::keys::ssh_encoding::Encode;

    const SSH_AGENT_FAILURE: u8 = 5;
    const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
    const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
    const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

    let mut r = PacketReader::new(req);
    let Some(op) = r.read_u8() else {
        return vec![SSH_AGENT_FAILURE];
    };
    match op {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let mut w = PacketWriter::new(SSH_AGENT_IDENTITIES_ANSWER);
            w.write_u32(keys.len() as u32);
            for (key, comment) in keys {
                let Ok(blob) = key.public_key().to_bytes() else {
                    return vec![SSH_AGENT_FAILURE];
                };
                w.write_bytes(&blob);
                w.write_str(comment);
            }
            w.into_bytes()
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let Some(key_blob) = r.read_bytes() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(data) = r.read_bytes() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let _flags = r.read_u32().unwrap_or(0);
            for (key, _) in keys {
                let Ok(blob) = key.public_key().to_bytes() else {
                    continue;
                };
                if blob == key_blob {
                    let Ok(sig) = Signer::try_sign(key.key_data(), &data) else {
                        return vec![SSH_AGENT_FAILURE];
                    };
                    let mut sig_wire = Vec::new();
                    if sig.encode(&mut sig_wire).is_err() {
                        return vec![SSH_AGENT_FAILURE];
                    }
                    let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
                    signed.lock().push(fp);
                    let mut w = PacketWriter::new(SSH_AGENT_SIGN_RESPONSE);
                    w.write_bytes(&sig_wire);
                    return w.into_bytes();
                }
            }
            vec![SSH_AGENT_FAILURE]
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}
