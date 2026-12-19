//! Native Rust SSH client session powered by `russh`.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use russh::client::{self, Handle, Handler};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::agent::AgentIdentity;
use russh::keys::known_hosts;
use russh::{Channel, ChannelMsg, Disconnect};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::agent::{connect_agent, discover_agent_endpoints};
use crate::{SessionError, SessionExit, SessionSize, SessionTransport};

static SSH_RUNTIME: OnceLock<Runtime> = OnceLock::new();

pub(crate) fn runtime() -> &'static Runtime {
    SSH_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("fjord-ssh-rt")
            .build()
            .expect("failed to initialize Tokio runtime for SSH")
    })
}

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(90);
const HOST_KEY_PROMPT_TIMEOUT: Duration = Duration::from_secs(60);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);
const MAX_HAPPY_EYEBALLS_ADDRS: usize = 8;
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_POOLED_HOSTS: usize = 32;
const MAX_CACHED_KEY_HINTS: usize = 256;
const MAX_JUMP_HOPS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    host: String,
    port: u16,
    username: String,
    host_key_policy: HostKeyPolicy,
    jump_chain: Option<String>,
}

struct PooledEntry {
    id: u64,
    handle: Arc<Handle<FjordClientHandler>>,
    last_used: Instant,
}

type KeyHintKey = (String, u16, String);
type KeyHintMap = HashMap<KeyHintKey, String>;

static SSH_POOL: OnceLock<Mutex<HashMap<PoolKey, PooledEntry>>> = OnceLock::new();
static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);
static LAST_KEY_CACHE: OnceLock<Mutex<KeyHintMap>> = OnceLock::new();

/// Interactive host-key verification prompt dispatched to the UI when connecting to an
/// unseen SSH server under `HostKeyPolicy::TrustOnFirstUse`.
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    responder: Option<oneshot::Sender<bool>>,
}

impl HostKeyPrompt {
    /// Respond `true` to trust and save this host key, or `false` to abort the connection.
    pub fn respond(mut self, trust: bool) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(trust);
        }
    }
}

impl Drop for HostKeyPrompt {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(false);
        }
    }
}

type HostKeyPromptHandler = Arc<dyn Fn(HostKeyPrompt) + Send + Sync>;

static HOST_KEY_PROMPT_HANDLER: OnceLock<Mutex<Option<HostKeyPromptHandler>>> = OnceLock::new();

/// Register a UI callback to interactively confirm unseen SSH host keys before trusting them.
pub fn set_host_key_prompt_handler(handler: Option<HostKeyPromptHandler>) {
    *HOST_KEY_PROMPT_HANDLER
        .get_or_init(|| Mutex::new(None))
        .lock() = handler;
}

async fn confirm_new_host_key(
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint: &str,
) -> Result<bool, &'static str> {
    let handler = HOST_KEY_PROMPT_HANDLER
        .get()
        .and_then(|slot| slot.lock().clone());
    let Some(handler) = handler else {
        // Headless/CLI tests without a UI handler fall back to automatic TOFU.
        return Ok(true);
    };
    let (tx, rx) = oneshot::channel();
    handler(HostKeyPrompt {
        host: host.to_string(),
        port,
        algorithm: algorithm.to_string(),
        fingerprint: fingerprint.to_string(),
        responder: Some(tx),
    });
    match tokio::time::timeout(HOST_KEY_PROMPT_TIMEOUT, rx).await {
        Ok(Ok(accepted)) => Ok(accepted),
        Ok(Err(_)) => Ok(false),
        Err(_) => Err("Host key verification prompt timed out after 60 seconds."),
    }
}

fn ssh_pool() -> &'static Mutex<HashMap<PoolKey, PooledEntry>> {
    SSH_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_key_cache() -> &'static Mutex<KeyHintMap> {
    LAST_KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pool_key_for(config: &SshConfig) -> Option<PoolKey> {
    // Only pool agent-authenticated sessions. Explicit password auth always authenticates fresh
    // so mismatched credentials can never reuse an existing connection.
    match config.auth {
        SshAuth::Agent | SshAuth::AgentOrPassword(_) => Some(PoolKey {
            host: config.host.to_ascii_lowercase(),
            port: config.port,
            username: config.username.clone(),
            host_key_policy: config.host_key_policy,
            jump_chain: config.jump_chain_key(),
        }),
        SshAuth::Password(_) => None,
    }
}

fn lookup_pooled_handle(key: &PoolKey) -> Option<(u64, Arc<Handle<FjordClientHandler>>)> {
    let mut pool = ssh_pool().lock();
    let now = Instant::now();
    // Prune closed or long-idle unreferenced entries opportunistically.
    pool.retain(|_, entry| {
        if entry.handle.is_closed() {
            return false;
        }
        Arc::strong_count(&entry.handle) > 1
            || now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL
    });
    if let Some(entry) = pool.get_mut(key) {
        entry.last_used = now;
        return Some((entry.id, Arc::clone(&entry.handle)));
    }
    None
}

fn insert_pooled_handle(key: PoolKey, handle: Arc<Handle<FjordClientHandler>>) -> u64 {
    let mut pool = ssh_pool().lock();
    let now = Instant::now();
    pool.retain(|_, entry| !entry.handle.is_closed());
    if pool.len() >= MAX_POOLED_HOSTS
        && !pool.contains_key(&key)
        && let Some(oldest_key) = pool
            .iter()
            .filter(|(_, e)| Arc::strong_count(&e.handle) == 1)
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone())
    {
        pool.remove(&oldest_key);
    }
    let id = NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed);
    pool.insert(
        key,
        PooledEntry {
            id,
            handle,
            last_used: now,
        },
    );
    id
}

pub(crate) fn evict_pooled_handle(key: &PoolKey, expected_id: u64) {
    let mut pool = ssh_pool().lock();
    if pool.get(key).is_some_and(|e| e.id == expected_id) {
        pool.remove(key);
    }
}

/// Clear all pooled SSH connections and cached key hints (for example, when locking the vault).
///
/// Active terminal/SFTP/forward channels continue running until closed, while idle handles are
/// disconnected immediately and no future connection can reuse them without re-authenticating.
pub fn clear_pooled_sessions() {
    let drained: Vec<Arc<Handle<FjordClientHandler>>> = {
        let mut pool = ssh_pool().lock();
        pool.drain().map(|(_, entry)| entry.handle).collect()
    };
    last_key_cache().lock().clear();

    if !drained.is_empty() {
        runtime().spawn(async move {
            for handle in drained {
                if Arc::strong_count(&handle) == 1 && !handle.is_closed() {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "", "en")
                        .await;
                }
            }
        });
    }
}

/// An acquired SSH transport handle, optionally shared via the per-host connection pool.
pub(crate) struct AcquiredSession {
    pub(crate) handle: Arc<Handle<FjordClientHandler>>,
    pub(crate) pool_ref: Option<(PoolKey, u64)>,
    pub(crate) reused: bool,
}

impl AcquiredSession {
    /// Disconnect dedicated (non-pooled) sessions cleanly. Pooled sessions stay warm
    /// for sibling channels (split panes, SFTP, port forwards).
    pub(crate) async fn release(self) {
        if self.pool_ref.is_none() {
            let _ = self
                .handle
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    /// Evict this handle from the pool if the underlying transport broke.
    pub(crate) fn mark_broken(&self) {
        if let Some((ref key, id)) = self.pool_ref {
            evict_pooled_handle(key, id);
        }
    }
}

/// Host key verification policy for SSH connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HostKeyPolicy {
    /// Trust unknown hosts on first connection (recording them in `~/.ssh/known_hosts`),
    /// and reject connections if a recorded host's key has changed.
    #[default]
    TrustOnFirstUse,
    /// Only connect to hosts already present in `~/.ssh/known_hosts`.
    Strict,
}

/// Authentication strategy for an SSH connection.
///
/// Passwords are stored in `Zeroizing<String>` and redacted from `Debug` output so
/// secrets are never written to logs and are scrubbed from memory on drop.
#[derive(Clone, Default)]
pub enum SshAuth {
    /// Authenticate using discovered SSH agents (1Password first, then `$SSH_AUTH_SOCK`).
    #[default]
    Agent,
    /// Try SSH agents first; if no agent key succeeds and a password is provided, try password auth.
    AgentOrPassword(Zeroizing<String>),
    /// Authenticate with password only.
    Password(Zeroizing<String>),
}

impl SshAuth {
    pub fn agent_or_password(password: String) -> Self {
        Self::AgentOrPassword(Zeroizing::new(password))
    }

    pub fn password(password: String) -> Self {
        Self::Password(Zeroizing::new(password))
    }
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshAuth::Agent => f.write_str("SshAuth::Agent"),
            SshAuth::AgentOrPassword(_) => f.write_str("SshAuth::AgentOrPassword([REDACTED])"),
            SshAuth::Password(_) => f.write_str("SshAuth::Password([REDACTED])"),
        }
    }
}

/// Connection parameters for spawning a native SSH session.
#[derive(Debug, Clone)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub host_key_policy: HostKeyPolicy,
    pub term: String,
    pub size: SessionSize,
    /// SSH keepalive interval in seconds (`0` disables keepalives).
    pub keepalive_interval_secs: u16,
    /// Optional bastion / jump host (`ProxyJump`) to tunnel this SSH connection through.
    pub jump_host: Option<Box<SshConfig>>,
}

/// Strip control characters (including ANSI/OSC escapes) and Unicode Bidi overrides
/// from untrusted strings before writing them to the terminal or UI.
pub fn sanitize_terminal_text(input: &str) -> String {
    input
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_override(c))
        .collect()
}

pub(crate) fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Validate an SSH hostname or IP literal against injection, control characters, and length bounds.
pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Missing hostname".to_string());
    }
    if host.len() > 255 {
        return Err("Hostname is too long (max 255 characters)".to_string());
    }
    if host.starts_with('-') {
        return Err("Hostname cannot start with '-'".to_string());
    }
    if host.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || is_bidi_override(c)
            || matches!(c, '/' | '\\' | '@' | '\0')
    }) {
        return Err("Hostname contains invalid characters".to_string());
    }
    Ok(())
}

/// Validate an SSH username against control characters, whitespace, leading `-`, and length bounds.
pub fn validate_ssh_username(username: &str) -> Result<(), String> {
    if username.is_empty() {
        return Err("Username cannot be empty".to_string());
    }
    if username.len() > 128 {
        return Err("Username is too long (max 128 characters)".to_string());
    }
    if username.starts_with('-') {
        return Err("Username cannot start with '-'".to_string());
    }
    if username
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_override(c) || c == '\0')
    {
        return Err("Username contains invalid characters".to_string());
    }
    Ok(())
}

impl SshConfig {
    /// Validate host, port, username, and any configured jump-host chain before connecting.
    pub fn validate(&self) -> Result<(), String> {
        let mut cursor = Some(self);
        let mut hops = 0usize;
        while let Some(cfg) = cursor {
            if hops > MAX_JUMP_HOPS {
                return Err(format!(
                    "SSH jump host chain exceeds maximum depth of {MAX_JUMP_HOPS} hops"
                ));
            }
            validate_ssh_host(&cfg.host)?;
            validate_ssh_username(&cfg.username)?;
            if cfg.port == 0 {
                return Err("Port must be between 1 and 65535".to_string());
            }
            cursor = cfg.jump_host.as_deref();
            hops += 1;
        }
        Ok(())
    }

    fn jump_chain_key(&self) -> Option<String> {
        let mut jump = self.jump_host.as_deref()?;
        let mut parts = Vec::new();
        let mut hops = 0usize;
        loop {
            parts.push(format!(
                "{}@{}:{}",
                jump.username,
                jump.host.to_ascii_lowercase(),
                jump.port
            ));
            hops += 1;
            if hops >= MAX_JUMP_HOPS {
                break;
            }
            match jump.jump_host.as_deref() {
                Some(next) => jump = next,
                None => break,
            }
        }
        Some(parts.join(","))
    }

    /// Return a copy of this configuration with any plaintext password stripped (retaining agent auth).
    pub fn without_password(&self) -> Self {
        Self {
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            auth: SshAuth::Agent,
            host_key_policy: self.host_key_policy,
            term: self.term.clone(),
            size: self.size,
            keepalive_interval_secs: self.keepalive_interval_secs,
            jump_host: self
                .jump_host
                .as_deref()
                .map(|j| Box::new(j.without_password())),
        }
    }

    /// Parse a user-entered target string such as `user@host`, `user@host:2222`,
    /// `host`, `ssh://user@host:22`, or `user@[2001:db8::1]:2222`.
    pub fn parse_target(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("Enter a hostname or user@host".to_string());
        }

        let stripped = trimmed
            .strip_prefix("ssh://")
            .unwrap_or(trimmed)
            .trim_end_matches('/');

        let (username, host_port) = match stripped.rsplit_once('@') {
            Some((u, hp)) if !u.trim().is_empty() => (u.trim().to_string(), hp.trim()),
            Some((_, hp)) => (default_username(), hp.trim()),
            None => (default_username(), stripped),
        };

        let (host, port) = parse_host_port(host_port)?;
        let cfg = Self {
            host,
            port,
            username,
            auth: SshAuth::Agent,
            host_key_policy: HostKeyPolicy::TrustOnFirstUse,
            term: "xterm-256color".to_string(),
            size: SessionSize::default(),
            keepalive_interval_secs: 30,
            jump_host: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn display_target(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.username, self.host)
        } else {
            format!("{}@{}:{}", self.username, self.host, self.port)
        }
    }
}

fn parse_host_port(input: &str) -> Result<(String, u16), String> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err("Unclosed IPv6 bracket in host".to_string());
        };
        if after.is_empty() {
            return Ok((addr.to_string(), 22));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err("Invalid syntax after IPv6 address".to_string());
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port: {port_str}"))?;
        if port == 0 {
            return Err("Port must be between 1 and 65535".to_string());
        }
        return Ok((addr.to_string(), port));
    }

    // If there is exactly one colon, treat the suffix as port; multiple colons indicate raw IPv6.
    if input.matches(':').count() == 1
        && let Some((host, port_str)) = input.rsplit_once(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port: {port_str}"))?;
        if port == 0 {
            return Err("Port must be between 1 and 65535".to_string());
        }
        return Ok((host.to_string(), port));
    }

    Ok((input.to_string(), 22))
}

fn default_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string())
}

enum SshCommand {
    Write(Vec<u8>),
    Resize(SessionSize),
    Close,
}

/// An active native SSH terminal session implementing `SessionTransport`.
pub struct SshSession {
    cmd_tx: mpsc::UnboundedSender<SshCommand>,
    closed: Arc<AtomicBool>,
    label: String,
}

impl SshSession {
    /// Spawn a background SSH connection and stream terminal output to `on_output`.
    pub fn spawn<F, E>(
        config: SshConfig,
        mut on_output: F,
        on_exit: E,
    ) -> Result<Arc<Self>, SessionError>
    where
        F: FnMut(&[u8]) + Send + 'static,
        E: FnOnce(SessionExit) + Send + 'static,
    {
        let label = config.display_target();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let task_closed = Arc::clone(&closed);

        runtime().spawn(async move {
            let exit = run_ssh_session(config, cmd_rx, &mut on_output, &task_closed).await;
            task_closed.store(true, Ordering::SeqCst);
            on_exit(exit);
        });

        Ok(Arc::new(Self {
            cmd_tx,
            closed,
            label,
        }))
    }
}

impl SessionTransport for SshSession {
    fn write(&self, data: &[u8]) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        self.cmd_tx
            .send(SshCommand::Write(data.to_vec()))
            .map_err(|_| SessionError::Closed)
    }

    fn resize(&self, size: SessionSize) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _ = self.cmd_tx.send(SshCommand::Resize(size));
        Ok(())
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = self.cmd_tx.send(SshCommand::Close);
        }
    }

    fn label(&self) -> String {
        self.label.clone()
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) struct FjordClientHandler {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) policy: HostKeyPolicy,
    pub(crate) status_tx: mpsc::UnboundedSender<String>,
    /// Keeps any underlying bastion/jump SSH session alive for the lifetime of this session.
    pub(crate) _jump_session: Option<Box<Handle<FjordClientHandler>>>,
}

#[derive(Debug)]
pub(crate) struct SshClientError(pub(crate) String);

impl fmt::Display for SshClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SshClientError {}

impl From<russh::Error> for SshClientError {
    fn from(err: russh::Error) -> Self {
        Self(err.to_string())
    }
}

impl FjordClientHandler {
    async fn confirm_and_learn_host_key(
        &self,
        pubkey: &russh::keys::PublicKey,
        safe_host: &str,
        alg: &str,
        fingerprint: &str,
    ) -> Result<bool, SshClientError> {
        match confirm_new_host_key(safe_host, self.port, alg, fingerprint).await {
            Ok(true) => {}
            Ok(false) => {
                let _ = self.status_tx.send(format!(
                    "\x1b[31mHost key rejected by user for {safe_host} ({alg} {fingerprint}).\x1b[0m\r\n"
                ));
                return Ok(false);
            }
            Err(timeout_msg) => {
                let _ = self.status_tx.send(format!("\x1b[31m{timeout_msg}\x1b[0m\r\n"));
                return Ok(false);
            }
        }

        let learn_host = self.host.clone();
        let learn_port = self.port;
        let learn_key = pubkey.clone();
        let learn_res = tokio::task::spawn_blocking(move || {
            known_hosts::learn_known_hosts(&learn_host, learn_port, &learn_key)
        })
        .await;
        match learn_res {
            Ok(Ok(())) => {
                let _ = self.status_tx.send(format!(
                    "\x1b[2mTrusted new host key ({alg} {fingerprint}) and added to ~/.ssh/known_hosts.\x1b[0m\r\n"
                ));
            }
            Ok(Err(err)) => {
                warn!("failed to save host key to known_hosts: {err}");
            }
            Err(err) => {
                warn!("known_hosts save task failed: {err}");
            }
        }
        Ok(true)
    }
}

impl Handler for FjordClientHandler {
    type Error = SshClientError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                russh::keys::PublicKey::from(cert.public_key().clone())
            }
        };

        let fingerprint = sanitize_terminal_text(&pubkey.fingerprint(russh::keys::HashAlg::Sha256).to_string());
        let alg = sanitize_terminal_text(pubkey.algorithm().as_ref());
        let safe_host = sanitize_terminal_text(&self.host);

        let check_host = self.host.clone();
        let check_port = self.port;
        let check_key = pubkey.clone();
        let check_res = tokio::task::spawn_blocking(move || {
            known_hosts::check_known_hosts(&check_host, check_port, &check_key)
        })
        .await
        .map_err(|err| SshClientError(format!("known_hosts task failed: {err}")))?;

        match check_res {
            Ok(true) => {
                debug!(host = %self.host, port = self.port, "host key verified in known_hosts");
                Ok(true)
            }
            Ok(false) => match self.policy {
                HostKeyPolicy::TrustOnFirstUse => {
                    self.confirm_and_learn_host_key(&pubkey, &safe_host, &alg, &fingerprint)
                        .await
                }
                HostKeyPolicy::Strict => {
                    let _ = self.status_tx.send(format!(
                        "\x1b[31mHost key verification failed: {safe_host} is not in ~/.ssh/known_hosts ({alg} {fingerprint}).\x1b[0m\r\n"
                    ));
                    Ok(false)
                }
            },
            Err(russh::keys::Error::KeyChanged { line }) => {
                let _ = self.status_tx.send(format!(
                    "\r\n\x1b[1;31mWARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\x1b[0m\r\n\
                     \x1b[31mOffending key in ~/.ssh/known_hosts:{line}\r\n\
                     Presented fingerprint: {alg} {fingerprint}\r\n\
                     Connection aborted to protect against man-in-the-middle attacks.\x1b[0m\r\n"
                ));
                Ok(false)
            }
            Err(russh::keys::Error::IO(io_err))
                if io_err.kind() == std::io::ErrorKind::NotFound
                    && self.policy == HostKeyPolicy::TrustOnFirstUse =>
            {
                self.confirm_and_learn_host_key(&pubkey, &safe_host, &alg, &fingerprint)
                    .await
            }
            Err(err) => {
                // Fail closed on unexpected known_hosts parse/permission errors.
                warn!("known_hosts check error (failing closed): {err}");
                let safe_err = sanitize_terminal_text(&err.to_string());
                let _ = self.status_tx.send(format!(
                    "\x1b[31mHost key verification failed due to known_hosts error: {safe_err}\x1b[0m\r\n"
                ));
                Ok(false)
            }
        }
    }
}

fn build_client_config(keepalive_interval_secs: u16) -> Arc<client::Config> {
    let keepalive_interval = if keepalive_interval_secs > 0 {
        Some(Duration::from_secs(keepalive_interval_secs as u64))
    } else {
        None
    };
    let mut client_cfg = client::Config {
        inactivity_timeout: Some(Duration::from_secs(60 * 60)),
        keepalive_interval,
        keepalive_max: 3,
        nodelay: true,
        channel_buffer_size: 256,
        ..Default::default()
    };
    client_cfg.window_size = 4 * 1024 * 1024;
    Arc::new(client_cfg)
}

/// Interleave IPv6 and IPv4 addresses per RFC 8305 (Happy Eyeballs) so an unreachable
/// address family never stalls connection setup for seconds.
fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let first_is_v6 = addrs[0].is_ipv6();
    let (mut primary, mut secondary): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs
        .into_iter()
        .partition(|a| a.is_ipv6() == first_is_v6);
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p = primary.drain(..);
    let mut s = secondary.drain(..);
    loop {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

/// Connect TCP using RFC 8305 Happy Eyeballs (150ms staggered family racing) with `TCP_NODELAY`.
async fn connect_tcp_happy_eyeballs(host: &str, port: u16) -> Result<TcpStream, String> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    let mut addrs = interleave_addrs(resolved);
    // Bound concurrent/staggered TCP fan-out against malicious DNS RRsets.
    addrs.truncate(MAX_HAPPY_EYEBALLS_ADDRS);
    if addrs.is_empty() {
        return Err(format!("No addresses resolved for {host}"));
    }
    if addrs.len() == 1 {
        let stream = TcpStream::connect(addrs[0])
            .await
            .map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let mut join_set: JoinSet<std::io::Result<TcpStream>> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<String> = None;

    join_set.spawn(TcpStream::connect(addrs[next_idx]));
    next_idx += 1;

    while !join_set.is_empty() || next_idx < addrs.len() {
        if next_idx < addrs.len() {
            match tokio::time::timeout(HAPPY_EYEBALLS_DELAY, join_set.join_next()).await {
                Ok(Some(Ok(Ok(stream)))) => {
                    join_set.abort_all();
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Some(Ok(Err(err)))) => {
                    last_err = Some(err.to_string());
                    // Immediate failover to the next address when an attempt fails fast.
                    join_set.spawn(TcpStream::connect(addrs[next_idx]));
                    next_idx += 1;
                }
                Ok(Some(Err(join_err))) => {
                    last_err = Some(join_err.to_string());
                }
                Ok(None) | Err(_) => {
                    // Delay elapsed without winner — start next staggered address attempt.
                    join_set.spawn(TcpStream::connect(addrs[next_idx]));
                    next_idx += 1;
                }
            }
        } else if let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(stream)) => {
                    join_set.abort_all();
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(err)) => last_err = Some(err.to_string()),
                Err(join_err) => last_err = Some(join_err.to_string()),
            }
        }
    }

    Err(last_err.unwrap_or_else(|| format!("Failed to connect to {host}:{port}")))
}

async fn connect_fresh_and_authenticate<F>(
    config: &SshConfig,
    on_output: &mut F,
) -> Result<(Handle<FjordClientHandler>, bool), String>
where
    F: FnMut(&[u8]),
{
    config.validate()?;

    // Collect the hop chain from outermost bastion to final target (max MAX_JUMP_HOPS + 1).
    let mut chain: Vec<&SshConfig> = Vec::with_capacity(2);
    let mut cursor = Some(config);
    while let Some(hop) = cursor {
        chain.push(hop);
        cursor = hop.jump_host.as_deref();
    }
    chain.reverse();

    let mut current_session: Option<Handle<FjordClientHandler>> = None;
    let mut all_used_agent = true;

    for (idx, hop) in chain.iter().enumerate() {
        let is_jump = idx + 1 < chain.len();
        if is_jump {
            let hop_label = sanitize_terminal_text(&hop.display_target());
            emit_line(
                on_output,
                &format!("\x1b[36m[Fjord]\x1b[0m Tunneling via jump host \x1b[1m{hop_label}\x1b[0m...\r\n"),
            );
        }

        let (status_tx, mut status_rx) = mpsc::unbounded_channel::<String>();
        let client_cfg = build_client_config(hop.keepalive_interval_secs);

        let connect_result: Result<Handle<FjordClientHandler>, String> = match current_session.take() {
            None => {
                let handler = FjordClientHandler {
                    host: hop.host.clone(),
                    port: hop.port,
                    policy: hop.host_key_policy,
                    status_tx,
                    _jump_session: None,
                };
                let tcp = match tokio::time::timeout(
                    SSH_CONNECT_TIMEOUT,
                    connect_tcp_happy_eyeballs(&hop.host, hop.port),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => return Err(format!("Connection failed: {err}")),
                    Err(_) => return Err("Connection timed out after 15 seconds.".to_string()),
                };
                match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, async {
                    client::connect_stream(client_cfg, tcp, handler)
                        .await
                        .map_err(|err| err.to_string())
                })
                .await
                {
                    Ok(Ok(handle)) => Ok(handle),
                    Ok(Err(err)) => Err(format!("Connection failed: {err}")),
                    Err(_) => Err("SSH handshake timed out.".to_string()),
                }
            }
            Some(prev_session) => {
                let direct_ch = tokio::time::timeout(
                    SSH_CONNECT_TIMEOUT,
                    prev_session.channel_open_direct_tcpip(
                        hop.host.clone(),
                        hop.port as u32,
                        "127.0.0.1".to_string(),
                        0,
                    ),
                )
                .await;
                match direct_ch {
                    Ok(Ok(channel)) => {
                        let handler = FjordClientHandler {
                            host: hop.host.clone(),
                            port: hop.port,
                            policy: hop.host_key_policy,
                            status_tx,
                            _jump_session: Some(Box::new(prev_session)),
                        };
                        let stream = channel.into_stream();
                        match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, async {
                            client::connect_stream(client_cfg, stream, handler)
                                .await
                                .map_err(|err| err.to_string())
                        })
                        .await
                        {
                            Ok(Ok(handle)) => Ok(handle),
                            Ok(Err(err)) => Err(format!("Connection failed: {err}")),
                            Err(_) => Err("SSH handshake timed out.".to_string()),
                        }
                    }
                    Ok(Err(err)) => {
                        let _ = prev_session
                            .disconnect(Disconnect::ByApplication, "", "en")
                            .await;
                        return Err(format!(
                            "Jump host direct-tcpip forward to {}:{} failed: {err}",
                            hop.host, hop.port
                        ));
                    }
                    Err(_) => {
                        let _ = prev_session
                            .disconnect(Disconnect::ByApplication, "", "en")
                            .await;
                        return Err(format!(
                            "Jump host forward to {}:{} timed out after 15 seconds.",
                            hop.host, hop.port
                        ));
                    }
                }
            }
        };

        while let Ok(msg) = status_rx.try_recv() {
            emit_line(on_output, &msg);
        }

        let mut session = connect_result?;

        let used_agent = match authenticate(&mut session, hop, on_output).await {
            Ok(used_agent) => used_agent,
            Err(err) => {
                let _ = session
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                return Err(format!("Authentication failed: {err}"));
            }
        };
        all_used_agent &= used_agent;
        current_session = Some(session);
    }

    let final_session =
        current_session.ok_or_else(|| "Empty SSH connection chain".to_string())?;
    Ok((final_session, all_used_agent))
}

/// Acquire a shared (multiplexed) SSH transport handle when eligible, or open a fresh one.
pub(crate) async fn acquire_pooled_session<F>(
    config: &SshConfig,
    on_output: &mut F,
) -> Result<AcquiredSession, String>
where
    F: FnMut(&[u8]),
{
    config.validate()?;
    let pool_key = pool_key_for(config);
    if let Some(ref key) = pool_key
        && let Some((id, handle)) = lookup_pooled_handle(key)
    {
        return Ok(AcquiredSession {
            handle,
            pool_ref: Some((key.clone(), id)),
            reused: true,
        });
    }

    let (handle, used_agent) = connect_fresh_and_authenticate(config, on_output).await?;
    let handle = Arc::new(handle);
    let pool_ref = if used_agent {
        pool_key.map(|key| {
            let id = insert_pooled_handle(key.clone(), Arc::clone(&handle));
            (key, id)
        })
    } else {
        None
    };

    Ok(AcquiredSession {
        handle,
        pool_ref,
        reused: false,
    })
}

/// Open an SSH session channel, multiplexing over an existing pooled connection when available
/// and transparently falling back to a fresh connection if the pooled handle is stale or full.
pub(crate) async fn open_pooled_session_channel<F>(
    config: &SshConfig,
    on_output: &mut F,
) -> Result<(AcquiredSession, Channel<client::Msg>), String>
where
    F: FnMut(&[u8]),
{
    config.validate()?;
    let pool_key = pool_key_for(config);
    if let Some(ref key) = pool_key
        && let Some((id, handle)) = lookup_pooled_handle(key)
    {
        match tokio::time::timeout(Duration::from_secs(10), handle.channel_open_session()).await {
            Ok(Ok(channel)) => {
                debug!(host = %config.host, port = config.port, "multiplexed channel over pooled SSH connection");
                return Ok((
                    AcquiredSession {
                        handle,
                        pool_ref: Some((key.clone(), id)),
                        reused: true,
                    },
                    channel,
                ));
            }
            Ok(Err(err)) => {
                debug!(host = %config.host, "pooled SSH channel_open_session failed ({err}); opening fresh connection");
                if handle.is_closed() {
                    evict_pooled_handle(key, id);
                }
            }
            Err(_) => {
                debug!(host = %config.host, "pooled SSH channel_open_session timed out; evicting handle");
                evict_pooled_handle(key, id);
            }
        }
    }

    let (handle, used_agent) = connect_fresh_and_authenticate(config, on_output).await?;
    let handle = Arc::new(handle);
    let channel = tokio::time::timeout(Duration::from_secs(15), handle.channel_open_session())
        .await
        .map_err(|_| "Timed out opening SSH session channel".to_string())?
        .map_err(|err| format!("Failed to open SSH session channel: {err}"))?;

    let pool_ref = if used_agent {
        pool_key.map(|key| {
            let id = insert_pooled_handle(key.clone(), Arc::clone(&handle));
            (key, id)
        })
    } else {
        None
    };

    Ok((
        AcquiredSession {
            handle,
            pool_ref,
            reused: false,
        },
        channel,
    ))
}

async fn run_ssh_session<F>(
    mut config: SshConfig,
    mut cmd_rx: mpsc::UnboundedReceiver<SshCommand>,
    on_output: &mut F,
    closed: &AtomicBool,
) -> SessionExit
where
    F: FnMut(&[u8]),
{
    if let Err(err) = config.validate() {
        let safe_err = sanitize_terminal_text(&err);
        emit_line(
            on_output,
            &format!("\x1b[31mInvalid SSH target:\x1b[0m {safe_err}\r\n"),
        );
        return SessionExit { code: Some(255) };
    }

    let target = sanitize_terminal_text(&config.display_target());
    emit_line(
        on_output,
        &format!("\x1b[36m[Fjord]\x1b[0m Connecting to \x1b[1m{target}\x1b[0m...\r\n"),
    );

    let open_res = open_pooled_session_channel(&config, on_output).await;
    // Immediately drop & zeroize any password material once authentication finishes.
    config.auth = SshAuth::Agent;

    let (acquired, mut channel) = match open_res {
        Ok(pair) => pair,
        Err(err) => {
            let safe_err = sanitize_terminal_text(&err);
            emit_line(on_output, &format!("\x1b[31m{safe_err}\x1b[0m\r\n"));
            return SessionExit { code: Some(255) };
        }
    };

    info!(
        %target,
        multiplexed = acquired.reused,
        "SSH channel open; starting interactive shell"
    );

    // Use the latest queued resize if the UI resized while connecting.
    let mut initial_size = config.size;
    let mut pending_writes: Vec<Vec<u8>> = Vec::new();
    while let Ok(cmd) = cmd_rx.try_recv() {
        match cmd {
            SshCommand::Resize(sz) => initial_size = sz,
            SshCommand::Write(bytes) => pending_writes.push(bytes),
            SshCommand::Close => {
                let _ = channel.close().await;
                acquired.release().await;
                return SessionExit { code: Some(0) };
            }
        }
    }

    // Pipeline PTY allocation (want_reply=false) with shell startup (want_reply=true)
    // to eliminate one full network RTT on every interactive SSH open.
    if let Err(err) = channel
        .request_pty(
            false,
            &config.term,
            initial_size.cols.max(2) as u32,
            initial_size.rows.max(1) as u32,
            initial_size.pixel_width as u32,
            initial_size.pixel_height as u32,
            &[],
        )
        .await
    {
        let safe_err = sanitize_terminal_text(&err.to_string());
        emit_line(
            on_output,
            &format!("\x1b[31mFailed to allocate remote PTY:\x1b[0m {safe_err}\r\n"),
        );
        acquired.release().await;
        return SessionExit { code: Some(255) };
    }

    if let Err(err) = channel.request_shell(true).await {
        let safe_err = sanitize_terminal_text(&err.to_string());
        emit_line(
            on_output,
            &format!("\x1b[31mFailed to start remote shell:\x1b[0m {safe_err}\r\n"),
        );
        acquired.release().await;
        return SessionExit { code: Some(255) };
    }

    // Clear the connecting status lines so the remote shell starts cleanly at top-left.
    emit_line(on_output, "\x1b[2J\x1b[H");

    for bytes in pending_writes {
        let _ = channel.data(bytes.as_slice()).await;
    }

    let mut exit_code: Option<u32> = None;

    loop {
        tokio::select! {
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) => {
                        on_output(data.as_ref());
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        on_output(data.as_ref());
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        break;
                    }
                    _ => {}
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SshCommand::Write(mut bytes)) => {
                        // Coalesce any immediately queued writes (e.g. burst paste) into one SSH packet.
                        let mut deferred_resize: Option<SessionSize> = None;
                        let mut should_close = false;
                        while bytes.len() < 32 * 1024 {
                            match cmd_rx.try_recv() {
                                Ok(SshCommand::Write(more)) => bytes.extend_from_slice(&more),
                                Ok(SshCommand::Resize(sz)) => deferred_resize = Some(sz),
                                Ok(SshCommand::Close) => {
                                    should_close = true;
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if channel.data(bytes.as_slice()).await.is_err() {
                            break;
                        }
                        if let Some(sz) = deferred_resize {
                            let _ = channel
                                .window_change(
                                    sz.cols.max(2) as u32,
                                    sz.rows.max(1) as u32,
                                    sz.pixel_width as u32,
                                    sz.pixel_height as u32,
                                )
                                .await;
                        }
                        if should_close {
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            break;
                        }
                    }
                    Some(SshCommand::Resize(sz)) => {
                        let _ = channel
                            .window_change(
                                sz.cols.max(2) as u32,
                                sz.rows.max(1) as u32,
                                sz.pixel_width as u32,
                                sz.pixel_height as u32,
                            )
                            .await;
                    }
                    Some(SshCommand::Close) | None => {
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        break;
                    }
                }
            }
        }

        if closed.load(Ordering::Relaxed) {
            break;
        }
    }

    if acquired.handle.is_closed() {
        acquired.mark_broken();
    }
    acquired.release().await;

    SessionExit { code: exit_code }
}

fn identity_fingerprint(identity: &AgentIdentity) -> String {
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

fn cache_key_hint(host: &str, port: u16, username: &str, fp: String) {
    let mut cache = last_key_cache().lock();
    if cache.len() >= MAX_CACHED_KEY_HINTS {
        cache.clear();
    }
    cache.insert(
        (host.to_ascii_lowercase(), port, username.to_string()),
        fp,
    );
}

fn lookup_key_hint(host: &str, port: u16, username: &str) -> Option<String> {
    last_key_cache()
        .lock()
        .get(&(host.to_ascii_lowercase(), port, username.to_string()))
        .cloned()
}

fn prioritize_by_fingerprint<T>(items: &mut [T], preferred_fp: Option<&str>, fp_of: impl Fn(&T) -> String) {
    let Some(preferred) = preferred_fp else {
        return;
    };
    if let Some(pos) = items.iter().position(|item| fp_of(item) == preferred)
        && pos > 0
    {
        items[..=pos].rotate_right(1);
    }
}

/// Returns `Ok(true)` if authenticated via SSH agent, `Ok(false)` if authenticated via password.
async fn authenticate<F>(
    session: &mut Handle<FjordClientHandler>,
    config: &SshConfig,
    on_output: &mut F,
) -> Result<bool, String>
where
    F: FnMut(&[u8]),
{
    let try_agent = matches!(config.auth, SshAuth::Agent | SshAuth::AgentOrPassword(_));
    let password = match &config.auth {
        SshAuth::Password(p) | SshAuth::AgentOrPassword(p) if !p.is_empty() => Some(p.as_str()),
        _ => None,
    };

    let mut agent_notes: Vec<String> = Vec::new();
    let preferred_fp = lookup_key_hint(&config.host, config.port, &config.username);

    if try_agent {
        let endpoints = discover_agent_endpoints();
        if endpoints.is_empty() {
            agent_notes.push("No local SSH agent socket/pipe found".to_string());
        } else {
            let best_rsa_hash = session
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();

            for endpoint in &endpoints {
                emit_line(
                    on_output,
                    &format!("\x1b[2mAuthenticating via {}...\x1b[0m\r\n", endpoint),
                );

                let mut agent = match connect_agent(endpoint).await {
                    Ok(client) => client,
                    Err(err) => {
                        debug!(%endpoint, "could not connect to agent: {err}");
                        agent_notes.push(format!("{endpoint}: {err}"));
                        continue;
                    }
                };

                let mut identities = match agent.request_identities().await {
                    Ok(ids) => ids,
                    Err(err) => {
                        agent_notes.push(format!("{endpoint}: failed to list keys ({err})"));
                        continue;
                    }
                };

                if identities.is_empty() {
                    agent_notes.push(format!("{endpoint}: no keys available"));
                    continue;
                }

                // Try the last-accepted key for this host first to avoid N-1 extra auth RTTs.
                prioritize_by_fingerprint(&mut identities, preferred_fp.as_deref(), identity_fingerprint);

                for identity in identities {
                    let fp = identity_fingerprint(&identity);
                    let result = match identity {
                        AgentIdentity::PublicKey { key, comment } => {
                            debug!(%endpoint, %comment, alg = %key.algorithm(), "trying agent public key");
                            let hash_alg = if key.algorithm().is_rsa() {
                                best_rsa_hash
                            } else {
                                None
                            };
                            session
                                .authenticate_publickey_with(
                                    &config.username,
                                    key,
                                    hash_alg,
                                    &mut agent,
                                )
                                .await
                        }
                        AgentIdentity::Certificate {
                            certificate,
                            comment,
                        } => {
                            debug!(%endpoint, %comment, "trying agent OpenSSH certificate");
                            session
                                .authenticate_certificate_with(
                                    &config.username,
                                    certificate,
                                    None,
                                    &mut agent,
                                )
                                .await
                        }
                    };

                    match result {
                        Ok(auth_res) if auth_res.success() => {
                            cache_key_hint(&config.host, config.port, &config.username, fp);
                            return Ok(true);
                        }
                        Ok(_) => continue,
                        Err(err) => {
                            debug!("agent signing declined or failed: {err}");
                            agent_notes.push(format!("{endpoint}: {err}"));
                        }
                    }
                }
            }
        }
    }

    if let Some(pwd) = password {
        emit_line(
            on_output,
            "\x1b[2mAuthenticating with password...\x1b[0m\r\n",
        );
        match session.authenticate_password(&config.username, pwd).await {
            Ok(res) if res.success() => return Ok(false),
            Ok(_) => {
                // Some servers (e.g. PAM-backed OpenSSH) require keyboard-interactive instead of password.
                if try_keyboard_interactive(session, &config.username, pwd).await {
                    return Ok(false);
                }
                return Err("Server rejected password authentication".to_string());
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    if agent_notes.is_empty() {
        Err("No SSH agent keys were accepted by the server".to_string())
    } else {
        Err(format!(
            "No SSH agent keys were accepted ({})",
            agent_notes.join("; ")
        ))
    }
}

async fn try_keyboard_interactive(
    session: &mut Handle<FjordClientHandler>,
    username: &str,
    password: &str,
) -> bool {
    let mut response = match session
        .authenticate_keyboard_interactive_start(username, None)
        .await
    {
        Ok(res) => res,
        Err(_) => return false,
    };

    for _ in 0..4 {
        match response {
            client::KeyboardInteractiveAuthResponse::Success => return true,
            client::KeyboardInteractiveAuthResponse::Failure { .. } => return false,
            client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                if prompts.len() > 4 {
                    return false;
                }
                // Only send the password to masked (non-echo) prompts so a hostile server
                // cannot trick the client into sending a password to an echoed field.
                let answers = prompts
                    .iter()
                    .map(|p| {
                        if p.echo {
                            String::new()
                        } else {
                            password.to_string()
                        }
                    })
                    .collect();
                match session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                {
                    Ok(next) => response = next,
                    Err(_) => return false,
                }
            }
        }
    }

    false
}

fn emit_line<F: FnMut(&[u8])>(on_output: &mut F, text: &str) {
    on_output(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_ssh_targets() {
        let cfg = SshConfig::parse_target("alice@prod.example.com").unwrap();
        assert_eq!(cfg.username, "alice");
        assert_eq!(cfg.host, "prod.example.com");
        assert_eq!(cfg.port, 22);
        assert_eq!(cfg.display_target(), "alice@prod.example.com");

        let cfg_port = SshConfig::parse_target("ssh://bob@10.0.0.5:2222/").unwrap();
        assert_eq!(cfg_port.username, "bob");
        assert_eq!(cfg_port.host, "10.0.0.5");
        assert_eq!(cfg_port.port, 2222);
        assert_eq!(cfg_port.display_target(), "bob@10.0.0.5:2222");

        let cfg_ipv6 = SshConfig::parse_target("admin@[2001:db8::1]:2200").unwrap();
        assert_eq!(cfg_ipv6.username, "admin");
        assert_eq!(cfg_ipv6.host, "2001:db8::1");
        assert_eq!(cfg_ipv6.port, 2200);
    }

    #[test]
    fn rejects_empty_or_invalid_ports() {
        assert!(SshConfig::parse_target("   ").is_err());
        assert!(SshConfig::parse_target("user@host:notaport").is_err());
    }

    #[test]
    fn redacts_passwords_in_debug_output() {
        let mut cfg = SshConfig::parse_target("alice@example.com").unwrap();
        cfg.auth = SshAuth::agent_or_password("super-secret-password-123".to_string());
        let formatted = format!("{cfg:?}");
        assert!(!formatted.contains("super-secret-password-123"));
        assert!(formatted.contains("[REDACTED]"));

        let stripped = cfg.without_password();
        assert!(matches!(stripped.auth, SshAuth::Agent));
    }

    #[test]
    fn rejects_malicious_targets_and_port_zero() {
        assert!(SshConfig::parse_target("user@example.com:0").is_err());
        assert!(SshConfig::parse_target("user@[::1]:0").is_err());
        assert!(SshConfig::parse_target("-oProxyCommand=evil@host").is_err());
        assert!(SshConfig::parse_target("alice@-evilhost").is_err());
        assert!(SshConfig::parse_target("alice@host\x1b[31m.com").is_err());
        assert!(SshConfig::parse_target("alice@host name.com").is_err());
        assert!(SshConfig::parse_target("alice@host\u{202e}.com").is_err());
    }

    #[test]
    fn sanitizes_terminal_escape_and_bidi_sequences() {
        let evil = "error: \x1b]52;c;SGVsbG8=\x07\x1b[31mfake\r\n\u{202e}spoof";
        let clean = sanitize_terminal_text(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{202e}'));
        assert!(clean.contains("error: "));
    }

    #[test]
    fn interleaves_ipv6_and_ipv4_for_happy_eyeballs() {
        let v6a: SocketAddr = "[2001:db8::1]:22".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:22".parse().unwrap();
        let v4a: SocketAddr = "192.0.2.1:22".parse().unwrap();
        let v4b: SocketAddr = "192.0.2.2:22".parse().unwrap();

        let ordered = interleave_addrs(vec![v6a, v6b, v4a, v4b]);
        assert_eq!(ordered, vec![v6a, v4a, v6b, v4b]);

        let ordered_v4_first = interleave_addrs(vec![v4a, v4b, v6a]);
        assert_eq!(ordered_v4_first, vec![v4a, v6a, v4b]);
    }

    #[test]
    fn prioritizes_cached_key_fingerprint_first() {
        let mut keys = vec!["fp-a", "fp-b", "fp-c", "fp-d"];
        prioritize_by_fingerprint(&mut keys, Some("fp-c"), |k| (*k).to_string());
        assert_eq!(keys, vec!["fp-c", "fp-a", "fp-b", "fp-d"]);
    }

    #[test]
    fn excludes_password_only_auth_from_connection_pool() {
        let mut cfg = SshConfig::parse_target("alice@Example.COM").unwrap();
        let key_upper = pool_key_for(&cfg).expect("agent auth should be poolable");
        let cfg_lower = SshConfig::parse_target("alice@example.com").unwrap();
        let key_lower = pool_key_for(&cfg_lower).expect("agent auth should be poolable");
        assert_eq!(key_upper, key_lower);

        cfg.auth = SshAuth::password("secret".to_string());
        assert!(pool_key_for(&cfg).is_none());
    }

    #[test]
    fn clear_pooled_sessions_scrubs_cached_key_hints() {
        cache_key_hint("Prod.Example.com", 22, "deploy", "SHA256:testfp".to_string());
        assert_eq!(
            lookup_key_hint("prod.example.com", 22, "deploy").as_deref(),
            Some("SHA256:testfp")
        );
        clear_pooled_sessions();
        assert!(lookup_key_hint("prod.example.com", 22, "deploy").is_none());
    }

    #[test]
    fn validates_jump_host_chains_and_separates_pool_keys() {
        let bastion = SshConfig::parse_target("ops@bastion.example.com:2222").unwrap();
        let direct = SshConfig::parse_target("app@internal.example.com").unwrap();
        let mut proxied = direct.clone();
        proxied.jump_host = Some(Box::new(bastion));

        assert!(proxied.validate().is_ok());
        assert_ne!(pool_key_for(&direct), pool_key_for(&proxied));

        // Build a chain exceeding MAX_JUMP_HOPS and ensure validate() rejects it.
        let mut deep = SshConfig::parse_target("u@h0.example.com").unwrap();
        for i in 1..=(MAX_JUMP_HOPS + 1) {
            let mut outer = SshConfig::parse_target(&format!("u@h{i}.example.com")).unwrap();
            outer.jump_host = Some(Box::new(deep));
            deep = outer;
        }
        assert!(deep.validate().is_err());
    }
}
