//! Native Rust SSH client session powered by `russh`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use russh::client::{self, AuthResult, ChannelOpenHandle, Handle, Handler};
use russh::keys::agent::AgentIdentity;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{
    Channel, ChannelMsg, ChannelOpenFailure, Disconnect, Limits, MethodKind, MethodSet, Preferred,
    Pty, Sig, cipher, compression, kex, mac,
};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::agent::{connect_agent, connect_raw_agent_stream, discover_agent_endpoints};
use crate::known_hosts::{
    CertCheckOutcome, KnownHostCheck, check_known_host_key, check_known_host_key_in_path,
    has_cert_authority_for_host, has_cert_authority_for_host_in_path, known_algorithms_for_host,
    known_algorithms_for_host_in_path, learn_known_hosts_in_path, learn_known_hosts_safe,
    verify_server_certificate, verify_server_certificate_in_path,
};
use crate::profiler;
use crate::proxy::{SshProxyConfig, SshProxyKind, connect_via_proxy};
use crate::{
    ExecOptions, ExecOutput, RemoteFileStat, SessionError, SessionExit, SessionExitKind,
    SessionFileContent, SessionSize, SessionTransport, SshSignal,
};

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
const KEYBOARD_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_AUTH_BANNER_BYTES: usize = 8 * 1024;
const MAX_REMOTE_FORWARD_CONNS: usize = 64;
const MAX_AGENT_FORWARD_CONNS: usize = 16;
/// RFC 4253 §9: rekey SSH transport at least every 1 GiB transferred or every 1 hour.
const SSH_REKEY_BYTE_LIMIT: usize = 1 << 30;
const SSH_REKEY_TIME_LIMIT: Duration = Duration::from_secs(60 * 60);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);
const MAX_HAPPY_EYEBALLS_ADDRS: usize = 8;
const MAX_AUTH_BANNERS: u8 = 16;
const MAX_KBD_INT_NAME_BYTES: usize = 256;
const MAX_KBD_INT_PROMPT_BYTES: usize = 512;
const SSH_AUTH_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_AGENT_SIGN_TIMEOUT: Duration = Duration::from_secs(90);
const SSH_DATA_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_CHANNEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Grace window after `SSH_MSG_CHANNEL_EOF` to receive the trailing RFC 4254 §6.10
/// `exit-status` / `exit-signal` and `SSH_MSG_CHANNEL_CLOSE` packets without hanging
/// against servers that omit `CLOSE`.
const SSH_EOF_CLOSE_GRACE: Duration = Duration::from_secs(2);
const MAX_KBD_INT_ROUNDS: usize = 12;
const AGENT_FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const AGENT_FORWARD_MAX_LIFETIME: Duration = Duration::from_secs(600);
const MAX_AGENT_PACKET_BYTES: usize = 256 * 1024;
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_POOLED_HOSTS: usize = 32;
const MAX_CACHED_KEY_HINTS: usize = 256;
const MAX_JUMP_HOPS: usize = 4;
const MAX_SSH_ENV_VARS: usize = 32;
const MAX_SSH_ENV_NAME_BYTES: usize = 128;
const MAX_SSH_ENV_VALUE_BYTES: usize = 1024;

type ProxyPoolIdentity = (SshProxyKind, String, u16, Option<String>);
type JumpHopPoolKey = (
    String,
    String,
    u16,
    HostKeyPolicy,
    Option<PathBuf>,
    Option<PathBuf>,
    Option<String>,
    Option<String>,
    Option<ProxyPoolIdentity>,
);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    host: String,
    port: u16,
    username: String,
    host_key_policy: HostKeyPolicy,
    known_hosts_path: Option<PathBuf>,
    agent_socket_override: Option<PathBuf>,
    preferred_key_fingerprint: Option<String>,
    inline_key_fingerprint: Option<String>,
    proxy: Option<ProxyPoolIdentity>,
    jump_chain: Vec<JumpHopPoolKey>,
}

struct PooledEntry {
    id: u64,
    handle: Arc<Handle<FjordClientHandler>>,
    last_used: Instant,
}

type KeyHintKey = (String, u16, String);
type KeyHintMap = HashMap<KeyHintKey, String>;

static SSH_POOL: OnceLock<Mutex<HashMap<PoolKey, PooledEntry>>> = OnceLock::new();
static POOL_REAPER_STARTED: OnceLock<()> = OnceLock::new();
static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);
static AUTH_CACHE_EPOCH: AtomicU64 = AtomicU64::new(1);
#[cfg(test)]
pub(crate) static AUTH_EPOCH_TEST_LOCK: Mutex<()> = Mutex::new(());
static LAST_KEY_CACHE: OnceLock<Mutex<KeyHintMap>> = OnceLock::new();

pub(crate) fn auth_cache_epoch() -> u64 {
    AUTH_CACHE_EPOCH.load(Ordering::Acquire)
}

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

/// A single input field in an RFC 4256 `keyboard-interactive` authentication challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPromptField {
    pub prompt: String,
    pub echo: bool,
}

/// Response submitted from the UI for an RFC 4256 `keyboard-interactive` prompt.
struct KeyboardInteractiveReply {
    answers: Vec<Zeroizing<String>>,
    save_password: bool,
}

/// Interactive MFA / PAM challenge (`keyboard-interactive`, RFC 4256) dispatched to the UI.
pub struct KeyboardInteractivePrompt {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub name: String,
    pub instructions: String,
    pub fields: Vec<AuthPromptField>,
    /// `true` only when this is a single masked password prompt (never an OTP/2FA/MFA challenge),
    /// indicating the UI may offer an opt-in "Save password to vault" checkbox.
    pub is_password_prompt: bool,
    responder: Option<oneshot::Sender<Option<KeyboardInteractiveReply>>>,
}

impl KeyboardInteractivePrompt {
    /// Submit user-entered answers without saving to the vault, or `None` to cancel authentication.
    pub fn respond(self, answers: Option<Vec<Zeroizing<String>>>) {
        self.respond_with_save(answers, false);
    }

    /// Submit user-entered answers along with whether the user opted in to saving the password
    /// to the encrypted vault once authentication succeeds.
    pub fn respond_with_save(
        mut self,
        answers: Option<Vec<Zeroizing<String>>>,
        save_password: bool,
    ) {
        if let Some(tx) = self.responder.take() {
            let reply = answers.map(|answers| KeyboardInteractiveReply {
                answers,
                save_password: save_password && self.is_password_prompt,
            });
            let _ = tx.send(reply);
        }
    }
}

impl Drop for KeyboardInteractivePrompt {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(None);
        }
    }
}

type KeyboardInteractiveHandler = Arc<dyn Fn(KeyboardInteractivePrompt) + Send + Sync>;

static KEYBOARD_INTERACTIVE_HANDLER: OnceLock<Mutex<Option<KeyboardInteractiveHandler>>> =
    OnceLock::new();

/// Register a UI callback to interactively answer RFC 4256 MFA / PAM prompts.
pub fn set_keyboard_interactive_handler(handler: Option<KeyboardInteractiveHandler>) {
    *KEYBOARD_INTERACTIVE_HANDLER
        .get_or_init(|| Mutex::new(None))
        .lock() = handler;
}

/// Callback invoked after interactive password authentication succeeds when the user opted in
/// to saving the password in the encrypted vault.
pub type PasswordSaveHandler = Arc<dyn Fn(String, u16, String, Zeroizing<String>) + Send + Sync>;

static PASSWORD_SAVE_HANDLER: OnceLock<Mutex<Option<PasswordSaveHandler>>> = OnceLock::new();

/// Register a UI callback to persist an interactively entered password after auth succeeds.
pub fn set_password_save_handler(handler: Option<PasswordSaveHandler>) {
    *PASSWORD_SAVE_HANDLER
        .get_or_init(|| Mutex::new(None))
        .lock() = handler;
}

fn notify_password_save(host: &str, port: u16, username: &str, password: Zeroizing<String>) {
    if let Some(handler) = PASSWORD_SAVE_HANDLER
        .get()
        .and_then(|slot| slot.lock().clone())
    {
        handler(host.to_string(), port, username.to_string(), password);
    }
}

async fn prompt_keyboard_interactive_ui(
    host: &str,
    port: u16,
    username: &str,
    name: String,
    instructions: String,
    fields: Vec<AuthPromptField>,
    is_password_prompt: bool,
) -> Option<KeyboardInteractiveReply> {
    let handler = KEYBOARD_INTERACTIVE_HANDLER
        .get()
        .and_then(|slot| slot.lock().clone())?;
    let (tx, rx) = oneshot::channel();
    handler(KeyboardInteractivePrompt {
        host: host.to_string(),
        port,
        username: username.to_string(),
        name,
        instructions,
        fields,
        is_password_prompt,
        responder: Some(tx),
    });
    match tokio::time::timeout(KEYBOARD_INTERACTIVE_TIMEOUT, rx).await {
        Ok(Ok(reply)) => reply,
        _ => None,
    }
}

/// Active remote port-forward target registered for RFC 4254 `-R` (`forwarded-tcpip`) channels.
#[derive(Debug, Clone)]
pub(crate) struct RemoteForwardTarget {
    pub(crate) bind_address: String,
    pub(crate) bound_port: u32,
    /// Pinned local destination socket addresses resolved once at tunnel startup (prevents DNS
    /// rebinding while supporting dual-stack `localhost` -> `::1` / `127.0.0.1` seamlessly).
    pub(crate) local_addrs: Vec<std::net::SocketAddr>,
}

pub(crate) struct RemoteForwardRegistry {
    target: Mutex<Option<RemoteForwardTarget>>,
    permits: Arc<Semaphore>,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
}

impl RemoteForwardRegistry {
    pub(crate) fn new(cancel_rx: tokio::sync::watch::Receiver<bool>) -> Self {
        Self {
            target: Mutex::new(None),
            permits: Arc::new(Semaphore::new(MAX_REMOTE_FORWARD_CONNS)),
            cancel_rx,
        }
    }

    pub(crate) fn set_target(&self, target: RemoteForwardTarget) {
        *self.target.lock() = Some(target);
    }

    pub(crate) fn clear(&self) {
        *self.target.lock() = None;
    }

    fn match_target(
        &self,
        connected_address: &str,
        connected_port: u32,
    ) -> Option<Vec<std::net::SocketAddr>> {
        let guard = self.target.lock();
        let t = guard.as_ref()?;
        if t.bound_port != connected_port {
            return None;
        }
        // OpenSSH servers may echo `"localhost"` or `"127.0.0.1"` or `"::1"` for loopback binds.
        let addr_matches = t.bind_address.eq_ignore_ascii_case(connected_address)
            || (crate::forward::is_loopback_host(&t.bind_address)
                && crate::forward::is_loopback_host(connected_address));
        addr_matches.then(|| t.local_addrs.clone())
    }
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
        // Fail closed when no UI confirmation handler is registered — never silently TOFU.
        return Err(
            "Host key verification requires user confirmation, but no prompt handler is active.",
        );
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

fn ensure_pool_reaper_started() {
    POOL_REAPER_STARTED.get_or_init(|| {
        runtime().spawn(async {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let expired: Vec<Arc<Handle<FjordClientHandler>>> = {
                    let mut pool = ssh_pool().lock();
                    let now = Instant::now();
                    let mut to_close = Vec::new();
                    pool.retain(|_, entry| {
                        if entry.handle.is_closed() {
                            return false;
                        }
                        let is_idle_unreferenced = Arc::strong_count(&entry.handle) == 1
                            && now.saturating_duration_since(entry.last_used) >= POOL_IDLE_TTL;
                        if is_idle_unreferenced {
                            to_close.push(Arc::clone(&entry.handle));
                            return false;
                        }
                        true
                    });
                    to_close
                };
                for handle in expired {
                    if Arc::strong_count(&handle) == 1 && !handle.is_closed() {
                        let _ = handle
                            .disconnect(Disconnect::ByApplication, "", "en")
                            .await;
                    }
                }
            }
        });
    });
}

fn pool_key_for(config: &SshConfig) -> Option<PoolKey> {
    // Never pool ForwardAgent sessions so closing the terminal immediately terminates remote
    // access to the local SSH agent. Also exclude any session where the final hop or any jump
    // hop carries password material so mismatched credentials can never reuse a pooled transport.
    if config.forward_agent {
        return None;
    }
    let uses_password_auth = |auth: &SshAuth| match auth {
        SshAuth::Agent => false,
        SshAuth::Password(_) => true,
        SshAuth::AgentOrPassword(p) => !p.is_empty(),
    };
    if uses_password_auth(&config.auth)
        || config
            .proxy
            .as_ref()
            .is_some_and(|p| p.password.is_some())
    {
        return None;
    }
    let mut jump = config.jump_host.as_deref();
    let mut hops = 0usize;
    while let Some(j) = jump {
        if uses_password_auth(&j.auth)
            || j.forward_agent
            || j.proxy.as_ref().is_some_and(|p| p.password.is_some())
        {
            return None;
        }
        hops += 1;
        if hops >= MAX_JUMP_HOPS {
            break;
        }
        jump = j.jump_host.as_deref();
    }
    Some(PoolKey {
        host: config.host.to_ascii_lowercase(),
        port: config.port,
        username: config.username.clone(),
        host_key_policy: config.host_key_policy,
        known_hosts_path: config.known_hosts_path.clone(),
        agent_socket_override: config.agent_socket_override.clone(),
        preferred_key_fingerprint: config
            .preferred_key_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        inline_key_fingerprint: config
            .private_key_pem
            .as_ref()
            .and_then(|pem| crate::keys::fingerprint_from_private_key_pem(pem.as_str())),
        proxy: config.proxy.as_ref().map(SshProxyConfig::pool_identity),
        jump_chain: config.jump_chain_key(),
    })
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
    ensure_pool_reaper_started();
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
    AUTH_CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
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
    /// Disconnect dedicated (non-pooled) sessions cleanly. Pooled or shared sessions stay warm
    /// for sibling channels (split panes, SFTP workers, port forwards).
    pub(crate) async fn release(self) {
        if self.pool_ref.is_none() && Arc::strong_count(&self.handle) == 1 {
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

/// Zeroizing wrapper for an OpenSSH private key PEM stored in memory; redacted from `Debug`.
#[derive(Clone)]
pub struct RedactedKeyPem(Zeroizing<String>);

impl RedactedKeyPem {
    pub fn new(pem: String) -> Self {
        Self(Zeroizing::new(pem))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for RedactedKeyPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_KEY_PEM]")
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
    /// Opt-in per-host SSH agent forwarding (`auth-agent-req@openssh.com`). Always `false` by default.
    pub forward_agent: bool,
    /// Optional SHA-256 fingerprint (`SHA256:...`) pinning authentication to a specific SSH agent key.
    pub preferred_key_fingerprint: Option<String>,
    /// Optional decrypted OpenSSH private key PEM loaded from `fjord-vault` (zeroized on drop).
    pub private_key_pem: Option<RedactedKeyPem>,
    /// Optional bastion / jump host (`ProxyJump`) to tunnel this SSH connection through.
    pub jump_host: Option<Box<SshConfig>>,
    /// Optional outbound HTTP CONNECT or SOCKS5 proxy for the TCP transport.
    pub proxy: Option<SshProxyConfig>,
    /// Optional RFC 4254 §6.4 environment variables (`SetEnv`) sent on session channel open.
    pub env_vars: Vec<(String, String)>,
    /// Optional remote command executed with a PTY instead of the default login shell.
    pub startup_command: Option<String>,
    /// Connect in tunnel-only mode (`-N`, keep transport alive without starting a remote shell).
    pub tunnel_only: bool,
    /// Optional explicit `known_hosts` file path (defaults to `~/.ssh/known_hosts` when `None`).
    /// Used by headless probes and loopback tests to isolate host-key state cleanly.
    pub known_hosts_path: Option<PathBuf>,
    /// Optional explicit SSH agent Unix socket path (defaults to normal agent discovery when `None`).
    /// Used by headless probes and loopback tests to exercise RFC 4252 §7 `publickey` auth
    /// without touching the user's real SSH agent or `$SSH_AUTH_SOCK`.
    pub agent_socket_override: Option<PathBuf>,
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

/// Validate an SSH hostname or IP literal strictly so `known_hosts` pattern metacharacters
/// (`*`, `?`, `,`, `!`, `#`, `|`, `[`, `]`, `:`, `;`, `%`) and control/bidi characters can
/// never be injected into host-key entries or proxy authorities.
pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Missing hostname".to_string());
    }
    if host.len() > 253 {
        return Err("Hostname is too long (max 253 characters)".to_string());
    }
    if host.starts_with('-') {
        return Err("Hostname cannot start with '-'".to_string());
    }
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return Err("Hostname contains invalid characters".to_string());
    }
    // Accept raw IPv4/IPv6 literals (and RFC 6874 IPv6%zone literals).
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if let Some((addr, zone)) = host.split_once('%') {
        if addr.parse::<std::net::Ipv6Addr>().is_ok()
            && !zone.is_empty()
            && zone.len() <= 64
            && zone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Ok(());
        }
        return Err("Hostname contains invalid IPv6 zone identifier".to_string());
    }
    // Otherwise require a strict DNS / local hostname (ASCII letters, digits, '.', '-', '_').
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("Hostname has invalid dot placement".to_string());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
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

/// Validate a single RFC 4254 §6.4 SSH environment variable name and value.
pub fn validate_ssh_env_var(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_SSH_ENV_NAME_BYTES {
        return Err(format!(
            "Environment variable name must be 1..={MAX_SSH_ENV_NAME_BYTES} characters"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "Invalid environment variable name `{}` (use ASCII letters, digits, and '_')",
            sanitize_terminal_text(name)
        ));
    }
    if value.len() > MAX_SSH_ENV_VALUE_BYTES {
        return Err(format!(
            "Environment variable `{name}` exceeds {MAX_SSH_ENV_VALUE_BYTES}-byte limit"
        ));
    }
    if value.chars().any(|c| c.is_control() || c == '\0') {
        return Err(format!(
            "Environment variable `{name}` contains invalid control characters"
        ));
    }
    Ok(())
}

/// Parse user-entered `KEY=VALUE` environment variable entries separated by commas, semicolons,
/// or newlines. Duplicate keys keep the last value.
pub fn parse_ssh_env_vars(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for token in raw.split([',', ';', '\n', '\r']) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!(
                "Invalid environment entry `{}` (expected KEY=VALUE)",
                sanitize_terminal_text(trimmed)
            ));
        };
        let key = k.trim();
        let val = v.trim();
        validate_ssh_env_var(key, val)?;
        if let Some(existing) = out.iter_mut().find(|(ek, _)| ek == key) {
            existing.1 = val.to_string();
        } else {
            if out.len() >= MAX_SSH_ENV_VARS {
                return Err(format!(
                    "Too many environment variables (max {MAX_SSH_ENV_VARS})"
                ));
            }
            out.push((key.to_string(), val.to_string()));
        }
    }
    Ok(out)
}

/// Format `(key, value)` pairs into a compact `KEY=VALUE, KEY2=VALUE2` string for UI editing.
pub fn format_ssh_env_vars(vars: &[(String, String)]) -> String {
    vars.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl SshConfig {
    /// Validate host, port, username, proxy, environment variables, and jump-host chain.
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
            if let Some(ref proxy) = cfg.proxy {
                proxy.validate()?;
            }
            if cfg.env_vars.len() > MAX_SSH_ENV_VARS {
                return Err(format!(
                    "Too many SSH environment variables (max {MAX_SSH_ENV_VARS})"
                ));
            }
            for (k, v) in &cfg.env_vars {
                validate_ssh_env_var(k, v)?;
            }
            if let Some(ref cmd) = cfg.startup_command {
                if cmd.len() > 4096 {
                    return Err("Startup command is too long (max 4096 bytes)".to_string());
                }
                if cmd.contains('\0') {
                    return Err("Startup command contains NUL byte".to_string());
                }
            }
            cursor = cfg.jump_host.as_deref();
            hops += 1;
        }
        Ok(())
    }

    fn jump_chain_key(&self) -> Vec<JumpHopPoolKey> {
        let mut parts = Vec::new();
        let mut cursor = self.jump_host.as_deref();
        let mut hops = 0usize;
        while let Some(jump) = cursor {
            parts.push((
                jump.username.clone(),
                jump.host.to_ascii_lowercase(),
                jump.port,
                jump.host_key_policy,
                jump.known_hosts_path.clone(),
                jump.agent_socket_override.clone(),
                jump.preferred_key_fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                jump.private_key_pem
                    .as_ref()
                    .and_then(|pem| crate::keys::fingerprint_from_private_key_pem(pem.as_str())),
                jump.proxy.as_ref().map(SshProxyConfig::pool_identity),
            ));
            hops += 1;
            if hops >= MAX_JUMP_HOPS {
                break;
            }
            cursor = jump.jump_host.as_deref();
        }
        parts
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
            forward_agent: self.forward_agent,
            preferred_key_fingerprint: self.preferred_key_fingerprint.clone(),
            private_key_pem: None,
            jump_host: self
                .jump_host
                .as_deref()
                .map(|j| Box::new(j.without_password())),
            proxy: self.proxy.as_ref().map(SshProxyConfig::without_password),
            env_vars: self.env_vars.clone(),
            startup_command: self.startup_command.clone(),
            tunnel_only: self.tunnel_only,
            known_hosts_path: self.known_hosts_path.clone(),
            agent_socket_override: self.agent_socket_override.clone(),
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
            forward_agent: false,
            preferred_key_fingerprint: None,
            private_key_pem: None,
            jump_host: None,
            proxy: None,
            env_vars: Vec::new(),
            startup_command: None,
            tunnel_only: false,
            known_hosts_path: None,
            agent_socket_override: None,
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
    Signal(SshSignal),
    Rekey,
    Close,
}

const MAX_SSH_EVENT_LOG_ENTRIES: usize = 256;

fn format_utc_hms_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn record_ssh_event(event_log: &Arc<Mutex<Vec<String>>>, message: impl AsRef<str>) {
    let clean = sanitize_terminal_text(message.as_ref().trim());
    if clean.is_empty() {
        return;
    }
    let line = format!("[{}] {}", format_utc_hms_now(), clean);
    let mut guard = event_log.lock();
    if guard.len() >= MAX_SSH_EVENT_LOG_ENTRIES {
        guard.remove(0);
    }
    guard.push(line);
}

/// An active native SSH terminal session implementing `SessionTransport`.
pub struct SshSession {
    cmd_tx: mpsc::UnboundedSender<SshCommand>,
    closed: Arc<AtomicBool>,
    label: String,
    event_log: Arc<Mutex<Vec<String>>>,
    live_handle: Arc<Mutex<Option<Arc<Handle<FjordClientHandler>>>>>,
}

impl SshSession {
    /// Spawn a background SSH connection and stream terminal output to `on_output`.
    pub fn spawn<F, E>(
        config: SshConfig,
        on_output: F,
        on_exit: E,
    ) -> Result<Arc<Self>, SessionError>
    where
        F: FnMut(&[u8]) + Send + 'static,
        E: FnOnce(SessionExit) + Send + 'static,
    {
        Self::spawn_with_hooks(config, false, on_output, || {}, on_exit)
    }

    /// Spawn a background SSH connection with an `on_connected` notification fired once the remote
    /// interactive shell is live. When `quiet_connecting` is `true` (used during automatic
    /// reconnect retries), status/error banners are recorded into `SessionExit::log_lines` instead
    /// of spamming the existing terminal scrollback.
    pub fn spawn_with_hooks<F, C, E>(
        config: SshConfig,
        quiet_connecting: bool,
        mut on_output: F,
        on_connected: C,
        on_exit: E,
    ) -> Result<Arc<Self>, SessionError>
    where
        F: FnMut(&[u8]) + Send + 'static,
        C: FnOnce() + Send + 'static,
        E: FnOnce(SessionExit) + Send + 'static,
    {
        let label = config.display_target();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let task_closed = Arc::clone(&closed);
        let event_log = Arc::new(Mutex::new(Vec::with_capacity(24)));
        let task_event_log = Arc::clone(&event_log);
        let live_handle: Arc<Mutex<Option<Arc<Handle<FjordClientHandler>>>>> =
            Arc::new(Mutex::new(None));
        let task_live_handle = Arc::clone(&live_handle);

        runtime().spawn(async move {
            let exit = run_ssh_session(
                config,
                quiet_connecting,
                cmd_rx,
                &mut on_output,
                on_connected,
                &task_closed,
                task_event_log,
                Arc::clone(&task_live_handle),
            )
            .await;
            *task_live_handle.lock() = None;
            task_closed.store(true, Ordering::SeqCst);
            on_exit(exit);
        });

        Ok(Arc::new(Self {
            cmd_tx,
            closed,
            label,
            event_log,
            live_handle,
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

    fn send_signal(&self, signal: SshSignal) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        self.cmd_tx
            .send(SshCommand::Signal(signal))
            .map_err(|_| SessionError::Closed)
    }

    fn request_rekey(&self) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        self.cmd_tx
            .send(SshCommand::Rekey)
            .map_err(|_| SessionError::Closed)
    }

    fn ssh_event_log(&self) -> Vec<String> {
        self.event_log.lock().clone()
    }

    fn exec_command(
        &self,
        command: &str,
        opts: ExecOptions,
        cancel: Arc<AtomicBool>,
    ) -> Result<ExecOutput, SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let cmd_owned = command.to_string();
        let event_log = Arc::clone(&self.event_log);
        runtime().block_on(exec_on_handle(handle, &cmd_owned, opts, cancel, event_log))
    }

    fn read_remote_file(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<SessionFileContent, SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        runtime()
            .block_on(crate::sftp::read_file_on_handle(handle, &path_owned, max_bytes))
            .map_err(SessionError::Unsupported)
    }

    fn write_remote_file(&self, path: &str, content: &[u8]) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        let bytes = content.to_vec();
        runtime()
            .block_on(crate::sftp::write_file_on_handle(handle, &path_owned, &bytes))
            .map_err(SessionError::Unsupported)
    }

    fn write_remote_file_private_new(
        &self,
        path: &str,
        content: &[u8],
    ) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        let bytes = content.to_vec();
        runtime()
            .block_on(crate::sftp::write_file_private_new_on_handle(
                handle,
                &path_owned,
                &bytes,
            ))
            .map_err(SessionError::Unsupported)
    }

    fn remove_remote_file(&self, path: &str) -> Result<(), SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        runtime()
            .block_on(crate::sftp::remove_file_on_handle(handle, &path_owned))
            .map_err(SessionError::Unsupported)
    }

    fn realpath_remote(&self, path: &str) -> Result<String, SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        runtime()
            .block_on(crate::sftp::realpath_on_handle(handle, &path_owned))
            .map_err(SessionError::Unsupported)
    }

    fn lstat_remote(&self, path: &str) -> Result<Option<RemoteFileStat>, SessionError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let handle = self
            .live_handle
            .lock()
            .clone()
            .ok_or_else(|| SessionError::Unsupported("SSH session is not connected yet".to_string()))?;
        if handle.is_closed() {
            return Err(SessionError::Closed);
        }
        let path_owned = path.to_string();
        runtime()
            .block_on(crate::sftp::lstat_on_handle(handle, &path_owned))
            .map_err(SessionError::Unsupported)
    }
}

/// Rewrite leading `sudo <args>` to a single `sudo -k -S -p '' -- <args>` invocation when
/// feeding a user-entered password over stdin.
///
/// Uses a single `sudo` invocation (no `-v && sudo -n` timestamp split) so non-TTY executions
/// work reliably under `sudo-rs` (Ubuntu 25.10+/26.04+), classic `sudo` with `tty_tickets`,
/// macOS, and non-POSIX remote login shells (`fish`, `csh`). Callers separately probe
/// `sudo -n true` beforehand so `NOPASSWD` hosts never receive the password over stdin.
pub fn prepare_sudo_stdin_command(command: &str) -> String {
    let trimmed = command.trim_start();
    if let Some(rest) = trimmed.strip_prefix("sudo")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let after = rest.trim_start();
        if after.starts_with("-k -S") {
            return command.to_string();
        }
        if after.starts_with("-- ") || after == "--" {
            return format!("sudo -k -S -p '' {after}");
        }
        return format!("sudo -k -S -p '' -- {after}");
    }
    command.to_string()
}

/// Rewrite leading `sudo <args>` to `sudo -n -- <args>` for non-interactive execution when
/// `NOPASSWD` or a cached credential is already available (never reads stdin).
pub fn prepare_sudo_noninteractive_command(command: &str) -> String {
    let trimmed = command.trim_start();
    if let Some(rest) = trimmed.strip_prefix("sudo")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let after = rest.trim_start();
        if after.starts_with("-n ") || after == "-n" {
            return command.to_string();
        }
        if after.starts_with("-- ") || after == "--" {
            return format!("sudo -n {after}");
        }
        return format!("sudo -n -- {after}");
    }
    command.to_string()
}

/// Probe whether `sudo -n true` succeeds on the remote host without sending any password.
///
/// Used before feeding a user-supplied sudo password over stdin so `NOPASSWD: ALL` hosts
/// execute via `sudo -n` without the password ever leaving Fjord.
async fn probe_remote_sudo_nopasswd(handle: &Arc<Handle<FjordClientHandler>>) -> bool {
    let Ok(Ok(mut ch)) =
        tokio::time::timeout(Duration::from_secs(5), handle.channel_open_session()).await
    else {
        return false;
    };
    if tokio::time::timeout(Duration::from_secs(5), ch.exec(true, b"sudo -n true"))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return false;
    }
    let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, ch.eof()).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let Ok(msg) = tokio::time::timeout_at(deadline, ch.wait()).await else {
            let _ = ch.close().await;
            return false;
        };
        match msg {
            Some(ChannelMsg::ExitStatus { exit_status }) => return exit_status == 0,
            Some(ChannelMsg::Close) | None => return false,
            _ => {}
        }
    }
}

/// Scrub any accidental echo/reflection of a user-supplied sudo password from command output.
pub fn redact_secret_from_output(text: String, secret: Option<&Zeroizing<String>>) -> String {
    if let Some(pwd) = secret
        && !pwd.is_empty()
        && text.contains(pwd.as_str())
    {
        return text.replace(pwd.as_str(), "[REDACTED]");
    }
    text
}

async fn exec_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    command: &str,
    opts: ExecOptions,
    cancel: Arc<AtomicBool>,
    event_log: Arc<Mutex<Vec<String>>>,
) -> Result<ExecOutput, SessionError> {
    if cancel.load(Ordering::Relaxed) {
        return Ok(ExecOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: None,
            signal: None,
            truncated: false,
            timed_out: false,
            cancelled: true,
        });
    }
    if command.contains('\0') {
        return Err(SessionError::Unsupported(
            "Command must not contain NUL bytes".to_string(),
        ));
    }

    let timeout = opts
        .timeout
        .clamp(Duration::from_secs(1), Duration::from_secs(300));
    let max_stdout = opts.max_stdout_bytes.clamp(1024, 512 * 1024);
    let max_stderr = opts.max_stderr_bytes.clamp(1024, 256 * 1024);

    let is_leading_sudo = {
        let t = command.trim_start();
        t.strip_prefix("sudo")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
    };
    let (effective_cmd, send_password) = if opts.sudo_password.is_some() && is_leading_sudo {
        if probe_remote_sudo_nopasswd(&handle).await {
            (prepare_sudo_noninteractive_command(command), false)
        } else {
            (prepare_sudo_stdin_command(command), true)
        }
    } else if opts.sudo_password.is_some() {
        (prepare_sudo_stdin_command(command), true)
    } else {
        (command.to_string(), false)
    };

    let mut channel = tokio::time::timeout(SSH_AUTH_RPC_TIMEOUT, handle.channel_open_session())
        .await
        .map_err(|_| SessionError::Unsupported("Timed out opening SSH exec channel".to_string()))?
        .map_err(|err| {
            SessionError::Unsupported(format!("Failed to open SSH exec channel: {err}"))
        })?;

    record_ssh_event(
        &event_log,
        format!(
            "MCP exec channel opened ({} bytes)",
            effective_cmd.len()
        ),
    );

    tokio::time::timeout(SSH_AUTH_RPC_TIMEOUT, channel.exec(true, effective_cmd.as_bytes()))
        .await
        .map_err(|_| SessionError::Unsupported("Timed out starting remote exec command".to_string()))?
        .map_err(|err| {
            SessionError::Unsupported(format!("Failed to start remote exec command: {err}"))
        })?;

    if send_password && let Some(ref pwd) = opts.sudo_password {
        let mut payload = Zeroizing::new(Vec::with_capacity(pwd.len() + 1));
        payload.extend_from_slice(pwd.as_bytes());
        payload.push(b'\n');
        let _ = tokio::time::timeout(SSH_DATA_WRITE_TIMEOUT, channel.data(payload.as_slice())).await;
        let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.eof()).await;
    } else {
        let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.eof()).await;
    }

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut truncated = false;
    let mut exit_code: Option<u32> = None;
    let mut signal: Option<String> = None;
    let mut timed_out = false;
    let mut cancelled = false;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut cancel_poll = tokio::time::interval(Duration::from_millis(100));
    cancel_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut eof_deadline: Option<tokio::time::Instant> = None;

    loop {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            let _ = tokio::time::timeout(
                SSH_CHANNEL_CLOSE_TIMEOUT,
                channel.signal(russh::Sig::TERM),
            )
            .await;
            let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                timed_out = true;
                let _ = tokio::time::timeout(
                    SSH_CHANNEL_CLOSE_TIMEOUT,
                    channel.signal(russh::Sig::TERM),
                ).await;
                let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                break;
            }
            () = async {
                match eof_deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                break;
            }
            _ = cancel_poll.tick() => {}
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) => {
                        let avail = max_stdout.saturating_sub(stdout_buf.len());
                        if avail > 0 {
                            let take = avail.min(data.len());
                            stdout_buf.extend_from_slice(&data[..take]);
                            if take < data.len() {
                                truncated = true;
                            }
                        } else if !data.is_empty() {
                            truncated = true;
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, ext }) => {
                        if ext == 1 {
                            let avail = max_stderr.saturating_sub(stderr_buf.len());
                            if avail > 0 {
                                let take = avail.min(data.len());
                                stderr_buf.extend_from_slice(&data[..take]);
                                if take < data.len() {
                                    truncated = true;
                                }
                            } else if !data.is_empty() {
                                truncated = true;
                            }
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                        signal = Some(format!("{signal_name:?}"));
                    }
                    Some(ChannelMsg::Eof) => {
                        eof_deadline.get_or_insert_with(|| tokio::time::Instant::now() + SSH_EOF_CLOSE_GRACE);
                    }
                    Some(ChannelMsg::Close) | None => {
                        break;
                    }
                    Some(_) => {}
                }
            }
        }
    }

    record_ssh_event(
        &event_log,
        format!(
            "MCP exec channel finished (exit={:?}, timed_out={}, cancelled={})",
            exit_code, timed_out, cancelled
        ),
    );

    let stdout_str = redact_secret_from_output(
        String::from_utf8_lossy(&stdout_buf).into_owned(),
        opts.sudo_password.as_ref(),
    );
    let stderr_str = redact_secret_from_output(
        String::from_utf8_lossy(&stderr_buf).into_owned(),
        opts.sudo_password.as_ref(),
    );

    Ok(ExecOutput {
        stdout: stdout_str,
        stderr: stderr_str,
        exit_code,
        signal,
        truncated,
        timed_out,
        cancelled,
    })
}

impl Drop for SshSession {
    fn drop(&mut self) {
        self.close();
    }
}

/// Lifecycle and key-pinning gate for opt-in `ForwardAgent` channels on an interactive shell.
#[derive(Clone)]
pub(crate) struct AgentForwardGate {
    enabled: Arc<AtomicBool>,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
    pinned_fingerprint: Option<String>,
}

impl AgentForwardGate {
    fn new(pinned_fingerprint: Option<String>) -> (Self, tokio::sync::watch::Sender<bool>) {
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let pinned = pinned_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (
            Self {
                enabled: Arc::new(AtomicBool::new(false)),
                cancel_rx,
                pinned_fingerprint: pinned,
            },
            cancel_tx,
        )
    }

    fn arm(&self) {
        self.enabled.store(true, Ordering::Release);
    }

    fn disarm(&self) {
        self.enabled.store(false, Ordering::Release);
    }
}

pub(crate) struct FjordClientHandler {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) policy: HostKeyPolicy,
    pub(crate) known_hosts_path: Option<PathBuf>,
    pub(crate) status_tx: mpsc::Sender<String>,
    pub(crate) event_log: Option<Arc<Mutex<Vec<String>>>>,
    pub(crate) banner_count: u8,
    /// Opt-in gate permitting `auth-agent@openssh.com` channels ONLY during an active
    /// interactive shell with `ForwardAgent` enabled; `None` rejects fail-closed.
    pub(crate) agent_forward_gate: Option<AgentForwardGate>,
    pub(crate) agent_forward_permits: Arc<Semaphore>,
    /// Optional `-R` remote port-forwarding target registry; `None` rejects all server-initiated forwards.
    pub(crate) remote_forward: Option<Arc<RemoteForwardRegistry>>,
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
                let _ = self.status_tx.try_send(format!(
                    "\x1b[31mHost key rejected by user for {safe_host} ({alg} {fingerprint}).\x1b[0m\r\n"
                ));
                return Ok(false);
            }
            Err(timeout_msg) => {
                let _ = self.status_tx.try_send(format!("\x1b[31m{timeout_msg}\x1b[0m\r\n"));
                return Ok(false);
            }
        }

        let learn_host = self.host.clone();
        let learn_port = self.port;
        let learn_key = pubkey.clone();
        let learn_kh_path = self.known_hosts_path.clone();
        let learn_res = tokio::task::spawn_blocking(move || match learn_kh_path {
            Some(ref path) => learn_known_hosts_in_path(&learn_host, learn_port, &learn_key, path),
            None => learn_known_hosts_safe(&learn_host, learn_port, &learn_key),
        })
        .await;
        match learn_res {
            Ok(Ok(())) => {
                let _ = self.status_tx.try_send(format!(
                    "\x1b[2mTrusted new host key ({alg} {fingerprint}) and added to ~/.ssh/known_hosts.\x1b[0m\r\n"
                ));
            }
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidInput
                ) =>
            {
                // Fail closed if a conflicting/revoked key appeared during the TOFU prompt
                // window or known_hosts was tampered with (symlink/permissions).
                warn!("aborting TOFU connection due to known_hosts conflict/policy error: {err}");
                let safe_err = sanitize_terminal_text(&err.to_string());
                let _ = self.status_tx.try_send(format!(
                    "\x1b[1;31mHost key verification aborted:\x1b[0m \x1b[31m{safe_err}\x1b[0m\r\n"
                ));
                return Ok(false);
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

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if self.banner_count >= MAX_AUTH_BANNERS {
            return Ok(());
        }
        let formatted = sanitize_auth_banner(banner);
        if !formatted.is_empty() {
            self.banner_count += 1;
            let _ = self.status_tx.try_send(format!("\x1b[2m{formatted}\x1b[0m"));
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some(ref registry) = self.remote_forward else {
            warn!(
                connected_address,
                connected_port,
                "rejecting unsolicited forwarded-tcpip channel on non-forwarding SSH session"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Some(local_addrs) = registry.match_target(connected_address, connected_port) else {
            warn!(
                connected_address,
                connected_port,
                "rejecting forwarded-tcpip channel for unregistered remote port"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(permit) = Arc::clone(&registry.permits).try_acquire_owned() else {
            warn!(
                connected_address,
                connected_port,
                "remote port forward concurrency limit ({MAX_REMOTE_FORWARD_CONNS}) reached; rejecting"
            );
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };

        let mut cancel_rx = registry.cancel_rx.clone();
        reply.accept().await;
        tokio::spawn(async move {
            const REMOTE_FORWARD_COPY_BUF_BYTES: usize = 64 * 1024;
            let _permit = permit;
            let connect_fut = async {
                let mut last_err = None;
                for addr in &local_addrs {
                    match TcpStream::connect(addr).await {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "no local forward target addresses",
                    )
                }))
            };

            let connect_res = tokio::select! {
                _ = crate::forward::wait_cancelled(&mut cancel_rx) => {
                    let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                    return;
                }
                res = tokio::time::timeout(SSH_CONNECT_TIMEOUT, connect_fut) => res,
            };

            match connect_res {
                Ok(Ok(mut local_stream)) => {
                    let _ = local_stream.set_nodelay(true);
                    let mut ssh_stream = channel.into_stream();
                    tokio::select! {
                        _ = crate::forward::wait_cancelled(&mut cancel_rx) => {}
                        _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut local_stream,
                            &mut ssh_stream,
                            REMOTE_FORWARD_COPY_BUF_BYTES,
                            REMOTE_FORWARD_COPY_BUF_BYTES,
                        ) => {}
                    }
                }
                Ok(Err(err)) => {
                    debug!(?local_addrs, "remote forward local connect failed: {err}");
                    let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                }
                Err(_) => {
                    debug!(?local_addrs, "remote forward local connect timed out");
                    let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                }
            }
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some(ref gate) = self.agent_forward_gate else {
            warn!("rejecting unsolicited SSH agent forwarding channel (ForwardAgent is disabled)");
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if !gate.enabled.load(Ordering::Acquire) {
            warn!("rejecting SSH agent forwarding channel outside active shell lifecycle");
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let Ok(permit) = Arc::clone(&self.agent_forward_permits).try_acquire_owned() else {
            warn!(
                "SSH agent forwarding concurrency limit ({MAX_AGENT_FORWARD_CONNS}) reached; rejecting"
            );
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        reply.accept().await;
        let mut cancel_rx = gate.cancel_rx.clone();
        let pinned_fp = gate.pinned_fingerprint.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let local_agent = tokio::select! {
                _ = crate::forward::wait_cancelled(&mut cancel_rx) => {
                    let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                    return;
                }
                res = tokio::time::timeout(
                    AGENT_FORWARD_CONNECT_TIMEOUT,
                    connect_raw_agent_stream(),
                ) => match res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        debug!("local SSH agent unavailable for forwarding: {err}");
                        let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                        return;
                    }
                    Err(_) => {
                        debug!("local SSH agent connect timed out for forwarding");
                        let _ = tokio::time::timeout(SSH_CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                        return;
                    }
                }
            };
            let ssh_stream = channel.into_stream();
            tokio::select! {
                _ = crate::forward::wait_cancelled(&mut cancel_rx) => {}
                _ = tokio::time::timeout(
                    AGENT_FORWARD_MAX_LIFETIME,
                    relay_filtered_agent_channel(ssh_stream, local_agent, pinned_fp.as_deref()),
                ) => {}
            }
        });
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_unknown(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let safe_host = sanitize_terminal_text(&self.host);

        let _hk_span = profiler::span("ssh.host_key_check");
        // If the server presented an OpenSSH host certificate, validate it against `@cert-authority`
        // and `@revoked` entries in `known_hosts` first.
        if let PublicKeyOrCertificate::Certificate(cert) = server_public_key {
            let check_host = self.host.clone();
            let check_port = self.port;
            let check_cert = cert.clone();
            let check_kh_path = self.known_hosts_path.clone();
            let cert_outcome = tokio::task::spawn_blocking(move || match check_kh_path {
                Some(ref path) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    verify_server_certificate_in_path(&check_host, check_port, &check_cert, now, path)
                }
                None => verify_server_certificate(&check_host, check_port, &check_cert),
            })
            .await
            .map_err(|err| SshClientError(format!("certificate check task failed: {err}")))?;

            match cert_outcome {
                CertCheckOutcome::TrustedCa { ca_fingerprint } => {
                    let safe_ca = sanitize_terminal_text(&ca_fingerprint);
                    debug!(
                        host = %self.host,
                        port = self.port,
                        ca = %safe_ca,
                        "host certificate verified via @cert-authority"
                    );
                    if let Some(ref log) = self.event_log {
                        record_ssh_event(
                            log,
                            format!(
                                "Verified host certificate for {safe_host}:{} via @cert-authority ({safe_ca})",
                                self.port
                            ),
                        );
                    }
                    let _ = self.status_tx.try_send(format!(
                        "\x1b[2mVerified host certificate via CA {safe_ca}.\x1b[0m\r\n"
                    ));
                    return Ok(true);
                }
                CertCheckOutcome::Revoked { line } => {
                    let _ = self.status_tx.try_send(format!(
                        "\r\n\x1b[1;31mWARNING: REMOTE HOST CERTIFICATE OR CA IS REVOKED!\x1b[0m\r\n\
                         \x1b[31mRevoked entry in ~/.ssh/known_hosts:{line}\r\n\
                         Connection aborted.\x1b[0m\r\n"
                    ));
                    return Ok(false);
                }
                CertCheckOutcome::Invalid(reason) => {
                    let safe_reason = sanitize_terminal_text(&reason);
                    let _ = self.status_tx.try_send(format!(
                        "\x1b[31mHost certificate verification failed for {safe_host}: {safe_reason}\x1b[0m\r\n"
                    ));
                    return Ok(false);
                }
                CertCheckOutcome::NoMatchingCa => {
                    // Fall through to bare public-key check in known_hosts.
                }
            }
        }

        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                russh::keys::PublicKey::from(cert.public_key().clone())
            }
        };

        let fingerprint =
            sanitize_terminal_text(&pubkey.fingerprint(HashAlg::Sha256).to_string());
        let alg = sanitize_terminal_text(pubkey.algorithm().as_ref());

        // Single Fjord-owned verification pass enforcing `@revoked`, case-insensitive & hashed
        // `|1|...` hostnames, `[host]:22`, algorithm-switching detection, and fail-closed I/O errors.
        let check_host = self.host.clone();
        let check_port = self.port;
        let check_key = pubkey.clone();
        let check_kh_path = self.known_hosts_path.clone();
        let check_res = tokio::task::spawn_blocking(move || match check_kh_path {
            Some(ref path) => check_known_host_key_in_path(&check_host, check_port, &check_key, path),
            None => check_known_host_key(&check_host, check_port, &check_key),
        })
        .await
        .map_err(|err| SshClientError(format!("known_hosts task failed: {err}")))?;

        match check_res {
            Ok(KnownHostCheck::Matched) => {
                debug!(host = %self.host, port = self.port, "host key verified in known_hosts");
                if let Some(ref log) = self.event_log {
                    record_ssh_event(
                        log,
                        format!(
                            "Host key verified in ~/.ssh/known_hosts ({alg} {fingerprint})"
                        ),
                    );
                }
                Ok(true)
            }
            Ok(KnownHostCheck::Revoked { line }) => {
                let _ = self.status_tx.try_send(format!(
                    "\r\n\x1b[1;31mWARNING: REMOTE HOST KEY IS REVOKED!\x1b[0m\r\n\
                     \x1b[31mRevoked key in ~/.ssh/known_hosts:{line}\r\n\
                     Presented fingerprint: {alg} {fingerprint}\r\n\
                     Connection aborted.\x1b[0m\r\n"
                ));
                Ok(false)
            }
            Ok(KnownHostCheck::Unknown) => match self.policy {
                HostKeyPolicy::TrustOnFirstUse => {
                    self.confirm_and_learn_host_key(&pubkey, &safe_host, &alg, &fingerprint)
                        .await
                }
                HostKeyPolicy::Strict => {
                    let _ = self.status_tx.try_send(format!(
                        "\x1b[31mHost key verification failed: {safe_host} is not in ~/.ssh/known_hosts ({alg} {fingerprint}).\x1b[0m\r\n"
                    ));
                    Ok(false)
                }
            },
            Ok(KnownHostCheck::KeyChanged { line }) => {
                let _ = self.status_tx.try_send(format!(
                    "\r\n\x1b[1;31mWARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\x1b[0m\r\n\
                     \x1b[31mOffending key in ~/.ssh/known_hosts:{line}\r\n\
                     Presented fingerprint: {alg} {fingerprint}\r\n\
                     Connection aborted to protect against man-in-the-middle attacks.\x1b[0m\r\n"
                ));
                Ok(false)
            }
            Err(err) => {
                // Fail closed on unexpected known_hosts parse/symlink/permission errors.
                warn!("known_hosts check error (failing closed): {err}");
                let safe_err = sanitize_terminal_text(&err.to_string());
                let _ = self.status_tx.try_send(format!(
                    "\x1b[31mHost key verification failed due to known_hosts error: {safe_err}\x1b[0m\r\n"
                ));
                Ok(false)
            }
        }
    }
}

/// Compute the standard OpenSSH `SHA256:...` fingerprint of an SSH wire public-key/cert blob.
fn sha256_wire_blob_fingerprint(key_blob: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(key_blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Read an SSH wire `string` (`u32` big-endian length + bytes) from `buf` at `offset`.
fn read_ssh_wire_string<'a>(buf: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let hdr = buf.get(*offset..(*offset).checked_add(4)?)?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    *offset += 4;
    let end = (*offset).checked_add(len)?;
    let slice = buf.get(*offset..end)?;
    *offset = end;
    Some(slice)
}

/// Filter an `SSH_AGENT_IDENTITIES_ANSWER (12)` payload to include only keys whose SHA-256
/// fingerprint matches `pinned_fp`. Returns `None` if malformed (caller returns `SSH_AGENT_FAILURE`).
fn filter_agent_identities_reply(resp_payload: &[u8], pinned_fp: &str) -> Option<Vec<u8>> {
    const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
    if resp_payload.first().copied() != Some(SSH_AGENT_IDENTITIES_ANSWER) || resp_payload.len() < 5
    {
        return None;
    }
    let count = u32::from_be_bytes([
        resp_payload[1],
        resp_payload[2],
        resp_payload[3],
        resp_payload[4],
    ]) as usize;
    let mut off = 5usize;
    let mut kept: Vec<(&[u8], &[u8])> = Vec::new();
    for _ in 0..count {
        let key_blob = read_ssh_wire_string(resp_payload, &mut off)?;
        let comment = read_ssh_wire_string(resp_payload, &mut off)?;
        if sha256_wire_blob_fingerprint(key_blob) == pinned_fp {
            kept.push((key_blob, comment));
        }
    }
    let mut out = Vec::with_capacity(
        5 + kept
            .iter()
            .map(|(k, c)| 8 + k.len() + c.len())
            .sum::<usize>(),
    );
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&(kept.len() as u32).to_be_bytes());
    for (key_blob, comment) in kept {
        out.extend_from_slice(&(key_blob.len() as u32).to_be_bytes());
        out.extend_from_slice(key_blob);
        out.extend_from_slice(&(comment.len() as u32).to_be_bytes());
        out.extend_from_slice(comment);
    }
    Some(out)
}

/// Compute the OpenSSH `SHA256:...` fingerprint of a raw SSH wire-encoded public key blob.
pub fn ssh_wire_key_fingerprint(key_blob: &[u8]) -> String {
    sha256_wire_blob_fingerprint(key_blob)
}

/// Public entrypoint for Fjord's allowlisted SSH agent forwarding relay (`draft-miller-ssh-agent`),
/// restricting remote peers to `REQUEST_IDENTITIES` / `SIGN_REQUEST` and optional key pinning.
pub async fn relay_filtered_agent_stream<S, A>(
    remote: S,
    local_agent: A,
    pinned_fingerprint: Option<&str>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    relay_filtered_agent_channel(remote, local_agent, pinned_fingerprint).await
}

/// Allowlisted SSH agent forwarding relay (`draft-miller-ssh-agent`):
/// Only permits read/sign operations (`SSH_AGENTC_REQUEST_IDENTITIES = 11` and
/// `SSH_AGENTC_SIGN_REQUEST = 13`) from the remote host, rejecting mutating or locking
/// requests (`ADD_IDENTITY`, `REMOVE_*`, `LOCK`, `UNLOCK`, `EXTENSION`) with `SSH_AGENT_FAILURE (5)`.
/// When `pinned_fingerprint` is `Some`, restricts both identity listing and signing strictly
/// to that exact key fingerprint.
async fn relay_filtered_agent_channel<S, A>(
    mut remote: S,
    mut local_agent: A,
    pinned_fingerprint: Option<&str>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SSH_AGENT_FAILURE: [u8; 5] = [0, 0, 0, 1, 5];
    const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    const SSH_AGENTC_SIGN_REQUEST: u8 = 13;

    let mut len_buf = [0u8; 4];
    loop {
        match tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, remote.read_exact(&mut len_buf))
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(err)) => return Err(err),
            Err(_) => return Ok(()),
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_AGENT_PACKET_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SSH agent message length out of bounds",
            ));
        }
        let mut payload = vec![0u8; msg_len];
        tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, remote.read_exact(&mut payload))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "agent read timed out"))??;

        let msg_type = payload[0];
        if !matches!(
            msg_type,
            SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST
        ) {
            warn!(
                msg_type,
                "blocked disallowed forwarded SSH agent opcode (returning SSH_AGENT_FAILURE)"
            );
            tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, async {
                remote.write_all(&SSH_AGENT_FAILURE).await?;
                remote.flush().await
            })
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "agent write timed out")
            })??;
            continue;
        }

        // Enforce host key pinning on forwarded SIGN_REQUEST before contacting the local agent.
        if msg_type == SSH_AGENTC_SIGN_REQUEST
            && let Some(pinned_fp) = pinned_fingerprint
        {
            let mut off = 1usize;
            let allowed = read_ssh_wire_string(&payload, &mut off)
                .is_some_and(|blob| sha256_wire_blob_fingerprint(blob) == pinned_fp);
            if !allowed {
                warn!("blocked forwarded SSH agent sign request for non-pinned key");
                tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, async {
                    remote.write_all(&SSH_AGENT_FAILURE).await?;
                    remote.flush().await
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "agent write timed out")
                })??;
                continue;
            }
        }

        tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, async {
            local_agent.write_all(&len_buf).await?;
            local_agent.write_all(&payload).await?;
            local_agent.flush().await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "local agent write timed out")
        })??;

        let mut resp_len_buf = [0u8; 4];
        tokio::time::timeout(
            AGENT_FORWARD_IDLE_TIMEOUT,
            local_agent.read_exact(&mut resp_len_buf),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "agent reply timed out"))??;
        let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_AGENT_PACKET_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local SSH agent reply length out of bounds",
            ));
        }
        let mut resp_payload = vec![0u8; resp_len];
        tokio::time::timeout(
            AGENT_FORWARD_IDLE_TIMEOUT,
            local_agent.read_exact(&mut resp_payload),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "agent reply timed out"))??;

        // Enforce host key pinning on REQUEST_IDENTITIES responses so unpinned keys are never exposed.
        let final_payload = if msg_type == SSH_AGENTC_REQUEST_IDENTITIES
            && let Some(pinned_fp) = pinned_fingerprint
        {
            filter_agent_identities_reply(&resp_payload, pinned_fp).unwrap_or_else(|| vec![5u8])
        } else {
            resp_payload
        };
        let final_len = (final_payload.len() as u32).to_be_bytes();

        tokio::time::timeout(AGENT_FORWARD_IDLE_TIMEOUT, async {
            remote.write_all(&final_len).await?;
            remote.write_all(&final_payload).await?;
            remote.flush().await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "agent reply write timed out")
        })??;
    }
}

/// Hardened SSH algorithm preference list aligned with RFC 9142, RFC 8709, and RFC 8332:
/// - Post-quantum hybrid + Curve25519 + strong DH SHA-2 KEX with strict KEX (`kex-strict-c-v00`).
/// - Ed25519, NIST ECDSA, and RSA-SHA2 host keys (excludes legacy SHA-1 `ssh-rsa`).
/// - AEAD (`chacha20-poly1305`, `aes256-gcm`) and AES-CTR ciphers (no CBC/3DES).
/// - Encrypt-then-MAC SHA-2 MACs only (no non-EtM, no SHA-1).
/// - Compression disabled (`none`).
pub(crate) fn hardened_preferred(advertise_host_certs: bool, preferred_host_keys: &[Algorithm]) -> Preferred {
    const HARDENED_KEX: &[kex::Name] = &[
        kex::MLKEM768X25519_SHA256,
        kex::CURVE25519,
        kex::CURVE25519_PRE_RFC_8731,
        kex::DH_G16_SHA512,
        kex::DH_G14_SHA256,
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ];
    const HARDENED_KEYS: &[Algorithm] = &[
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
    ];
    const HARDENED_CIPHERS: &[cipher::Name] = &[
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_256_CTR,
        cipher::AES_128_CTR,
    ];
    const HARDENED_MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM];
    const NO_COMPRESSION: &[compression::Name] = &[compression::NONE];

    // Prioritize any already-pinned hardened host-key algorithms for this host so multi-key
    // servers present the pinned algorithm first rather than triggering false mismatches.
    let keys: Cow<'static, [Algorithm]> = if preferred_host_keys.is_empty() {
        Cow::Borrowed(HARDENED_KEYS)
    } else {
        let mut ordered = Vec::with_capacity(HARDENED_KEYS.len());
        for alg in preferred_host_keys {
            if matches!(alg, Algorithm::Rsa { .. }) {
                for rsa_sha2 in [
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha512),
                    },
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256),
                    },
                ] {
                    if !ordered.contains(&rsa_sha2) {
                        ordered.push(rsa_sha2);
                    }
                }
            } else if HARDENED_KEYS.contains(alg) && !ordered.contains(alg) {
                ordered.push(alg.clone());
            }
        }
        for alg in HARDENED_KEYS {
            if !ordered.contains(alg) {
                ordered.push(alg.clone());
            }
        }
        Cow::Owned(ordered)
    };

    Preferred {
        kex: Cow::Borrowed(HARDENED_KEX),
        key: keys,
        host_key_certificates: if advertise_host_certs {
            Cow::Borrowed(HARDENED_KEYS)
        } else {
            Cow::Borrowed(&[])
        },
        cipher: Cow::Borrowed(HARDENED_CIPHERS),
        mac: Cow::Borrowed(HARDENED_MACS),
        compression: Cow::Borrowed(NO_COMPRESSION),
    }
}

/// Sanitize an RFC 4252 §5.3 `SSH_MSG_USERAUTH_BANNER` for safe terminal display:
/// bounds total size and strips all control/ANSI/OSC/Bidi sequences while preserving line breaks.
fn sanitize_auth_banner(banner: &str) -> String {
    if banner.trim().is_empty() {
        return String::new();
    }
    let truncated = if banner.len() > MAX_AUTH_BANNER_BYTES {
        let mut end = MAX_AUTH_BANNER_BYTES;
        while end > 0 && !banner.is_char_boundary(end) {
            end -= 1;
        }
        &banner[..end]
    } else {
        banner
    };
    let mut out = String::new();
    for line in truncated.lines() {
        let clean = sanitize_terminal_text(line);
        out.push_str(&clean);
        out.push_str("\r\n");
    }
    out
}

fn build_client_config(
    keepalive_interval_secs: u16,
    advertise_host_certs: bool,
    preferred_host_keys: &[Algorithm],
) -> Arc<client::Config> {
    let keepalive_interval = if keepalive_interval_secs > 0 {
        Some(Duration::from_secs(keepalive_interval_secs as u64))
    } else {
        None
    };
    let mut client_cfg = client::Config {
        // Leave inactivity_timeout unset so idle sessions and port forwards stay alive when
        // keepalives are disabled (`keepalive_interval_secs == 0`); when enabled, keepalive
        // probes (`keepalive_interval` * `keepalive_max`) detect dead links promptly.
        inactivity_timeout: None,
        keepalive_interval,
        keepalive_max: 3,
        nodelay: true,
        channel_buffer_size: 256,
        preferred: hardened_preferred(advertise_host_certs, preferred_host_keys),
        limits: Limits::new(
            SSH_REKEY_BYTE_LIMIT,
            SSH_REKEY_BYTE_LIMIT,
            SSH_REKEY_TIME_LIMIT,
        ),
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
pub(crate) async fn connect_tcp_happy_eyeballs(host: &str, port: u16) -> Result<TcpStream, String> {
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
    agent_forward_gate: Option<AgentForwardGate>,
    event_log: Option<Arc<Mutex<Vec<String>>>>,
    on_output: &mut F,
) -> Result<(Handle<FjordClientHandler>, bool, Option<Zeroizing<String>>), String>
where
    F: FnMut(&[u8]),
{
    connect_fresh_with_options(config, None, agent_forward_gate, event_log, on_output).await
}

/// Establish a dedicated (non-pooled) SSH connection wired to accept `-R` remote port forwards
/// for `registry` only.
pub(crate) async fn connect_dedicated_for_remote_forward(
    config: &SshConfig,
    registry: Arc<RemoteForwardRegistry>,
) -> Result<Handle<FjordClientHandler>, String> {
    let mut sink = |_bytes: &[u8]| {};
    let (handle, _, _) =
        connect_fresh_with_options(config, Some(registry), None, None, &mut sink).await?;
    Ok(handle)
}

async fn connect_fresh_with_options<F>(
    config: &SshConfig,
    remote_forward: Option<Arc<RemoteForwardRegistry>>,
    agent_forward_gate: Option<AgentForwardGate>,
    event_log: Option<Arc<Mutex<Vec<String>>>>,
    on_output: &mut F,
) -> Result<(Handle<FjordClientHandler>, bool, Option<Zeroizing<String>>), String>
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
    let mut final_captured_password: Option<Zeroizing<String>> = None;

    for (idx, hop) in chain.iter().enumerate() {
        let is_final = idx + 1 == chain.len();
        let is_jump = !is_final;
        if is_jump {
            let hop_label = sanitize_terminal_text(&hop.display_target());
            emit_line(
                on_output,
                &format!(
                    "\x1b[36m[Fjord]\x1b[0m Tunneling via jump host \x1b[1m{hop_label}\x1b[0m...\r\n"
                ),
            );
        }

        let (status_tx, mut status_rx) = mpsc::channel::<String>(64);
        let hop_host = hop.host.clone();
        let hop_port = hop.port;
        let hop_kh_path = hop.known_hosts_path.clone();
        let (advertise_certs, known_algs) = tokio::task::spawn_blocking(move || match hop_kh_path {
            Some(ref path) => (
                has_cert_authority_for_host_in_path(&hop_host, hop_port, path),
                known_algorithms_for_host_in_path(&hop_host, hop_port, path),
            ),
            None => (
                has_cert_authority_for_host(&hop_host, hop_port),
                known_algorithms_for_host(&hop_host, hop_port),
            ),
        })
        .await
        .unwrap_or((false, Vec::new()));
        let client_cfg =
            build_client_config(hop.keepalive_interval_secs, advertise_certs, &known_algs);
        let hop_remote_forward = if is_final {
            remote_forward.clone()
        } else {
            None
        };

        let connect_result: Result<Handle<FjordClientHandler>, String> = match current_session.take() {
            None => {
                let handler = FjordClientHandler {
                    host: hop.host.clone(),
                    port: hop.port,
                    policy: hop.host_key_policy,
                    known_hosts_path: hop.known_hosts_path.clone(),
                    status_tx,
                    event_log: event_log.clone(),
                    banner_count: 0,
                    agent_forward_gate: if is_final && hop.forward_agent {
                        agent_forward_gate.clone()
                    } else {
                        None
                    },
                    agent_forward_permits: Arc::new(Semaphore::new(MAX_AGENT_FORWARD_CONNS)),
                    remote_forward: hop_remote_forward,
                    _jump_session: None,
                };
                let t_tcp = Instant::now();
                let tcp = if let Some(ref proxy) = hop.proxy {
                    let proxy_label = sanitize_terminal_text(&proxy.display_redacted());
                    emit_line(
                        on_output,
                        &format!(
                            "\x1b[2mConnecting via proxy {proxy_label}...\x1b[0m\r\n"
                        ),
                    );
                    match tokio::time::timeout(
                        SSH_CONNECT_TIMEOUT,
                        connect_via_proxy(proxy, &hop.host, hop.port),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => return Err(format!("Connection failed: {err}")),
                        Err(_) => {
                            return Err("Proxy connection timed out after 15 seconds.".to_string());
                        }
                    }
                } else {
                    match tokio::time::timeout(
                        SSH_CONNECT_TIMEOUT,
                        connect_tcp_happy_eyeballs(&hop.host, hop.port),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => return Err(format!("Connection failed: {err}")),
                        Err(_) => return Err("Connection timed out after 15 seconds.".to_string()),
                    }
                };
                let tcp_us = t_tcp.elapsed().as_micros() as u64;
                profiler::record_scope("ssh.tcp_connect", tcp_us, None);
                profiler::milestone(
                    "ssh",
                    "tcp_connect",
                    format!("hop={idx} proxy={} us={tcp_us}", hop.proxy.is_some()),
                );
                if let Some(ref log) = event_log
                    && let Ok(peer) = tcp.peer_addr()
                {
                    record_ssh_event(log, format!("TCP transport connected to peer {peer}"));
                }
                let t_kex = Instant::now();
                match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, async {
                    client::connect_stream(client_cfg, tcp, handler)
                        .await
                        .map_err(|err| err.to_string())
                })
                .await
                {
                    Ok(Ok(handle)) => {
                        let kex_us = t_kex.elapsed().as_micros() as u64;
                        profiler::record_scope("ssh.kex_handshake", kex_us, None);
                        profiler::milestone("ssh", "kex_ok", format!("hop={idx} us={kex_us}"));
                        Ok(handle)
                    }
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
                            known_hosts_path: hop.known_hosts_path.clone(),
                            status_tx,
                            event_log: event_log.clone(),
                            banner_count: 0,
                            agent_forward_gate: if is_final && hop.forward_agent {
                                agent_forward_gate.clone()
                            } else {
                                None
                            },
                            agent_forward_permits: Arc::new(Semaphore::new(
                                MAX_AGENT_FORWARD_CONNS,
                            )),
                            remote_forward: hop_remote_forward,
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

        let t_auth = Instant::now();
        let auth_result = authenticate(&mut session, hop, &mut status_rx, on_output).await;
        while let Ok(msg) = status_rx.try_recv() {
            emit_line(on_output, &msg);
        }

        let (used_agent, hop_password) = match auth_result {
            Ok(res) => {
                let auth_us = t_auth.elapsed().as_micros() as u64;
                profiler::record_scope("ssh.auth", auth_us, None);
                profiler::milestone(
                    "ssh",
                    "auth_ok",
                    format!("hop={idx} agent={} us={auth_us}", res.0),
                );
                res
            }
            Err(err) => {
                profiler::milestone("ssh", "auth_failed", format!("hop={idx}"));
                let _ = session
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                return Err(format!("Authentication failed: {err}"));
            }
        };
        all_used_agent &= used_agent;
        if is_final {
            final_captured_password = hop_password;
        }
        current_session = Some(session);
    }

    let final_session =
        current_session.ok_or_else(|| "Empty SSH connection chain".to_string())?;
    Ok((final_session, all_used_agent, final_captured_password))
}

/// Acquire a shared (multiplexed) SSH transport handle when eligible, or open a fresh one.
pub(crate) async fn acquire_pooled_session<F>(
    config: &SshConfig,
    on_output: &mut F,
) -> Result<AcquiredSession, String>
where
    F: FnMut(&[u8]),
{
    acquire_pooled_session_with_log(config, None, on_output).await
}

async fn acquire_pooled_session_with_log<F>(
    config: &SshConfig,
    event_log: Option<Arc<Mutex<Vec<String>>>>,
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

    let epoch = auth_cache_epoch();
    let (handle, used_agent, _) =
        connect_fresh_and_authenticate(config, None, event_log, on_output).await?;
    let handle = Arc::new(handle);
    let pool_ref = if used_agent && auth_cache_epoch() == epoch {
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
    agent_forward_gate: Option<AgentForwardGate>,
    event_log: Option<Arc<Mutex<Vec<String>>>>,
    on_output: &mut F,
) -> Result<(AcquiredSession, Channel<client::Msg>), String>
where
    F: FnMut(&[u8]),
{
    let (acquired, channel, _) =
        open_session_channel_inner(config, None, agent_forward_gate, event_log, on_output).await?;
    Ok((acquired, channel))
}

/// Open an SSH session channel for SFTP, first attempting to multiplex over `shared_handle`
/// (the SFTP tab's own authenticated transport, even when authenticated with password or MFA),
/// then over the global SSH agent pool, and finally establishing a fresh connection.
///
/// Never enables `ForwardAgent` on SFTP channels.
///
/// Returns `(acquired_session, channel, captured_interactive_password)`.
pub(crate) async fn open_sftp_session_channel<F>(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    on_output: &mut F,
) -> Result<(AcquiredSession, Channel<client::Msg>, Option<Zeroizing<String>>), String>
where
    F: FnMut(&[u8]),
{
    open_session_channel_inner(config, shared_handle, None, None, on_output).await
}

async fn open_session_channel_inner<F>(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    agent_forward_gate: Option<AgentForwardGate>,
    event_log: Option<Arc<Mutex<Vec<String>>>>,
    on_output: &mut F,
) -> Result<(AcquiredSession, Channel<client::Msg>, Option<Zeroizing<String>>), String>
where
    F: FnMut(&[u8]),
{
    config.validate()?;

    if let Some(handle) = shared_handle
        && !handle.is_closed()
    {
        match tokio::time::timeout(Duration::from_secs(10), handle.channel_open_session()).await {
            Ok(Ok(channel)) => {
                debug!(
                    host = %config.host,
                    port = config.port,
                    "multiplexed channel over SFTP tab shared SSH transport"
                );
                return Ok((
                    AcquiredSession {
                        handle: Arc::clone(handle),
                        pool_ref: None,
                        reused: true,
                    },
                    channel,
                    None,
                ));
            }
            Ok(Err(err)) => {
                debug!(
                    host = %config.host,
                    "shared SFTP SSH channel_open_session failed ({err}); falling back"
                );
            }
            Err(_) => {
                debug!(
                    host = %config.host,
                    "shared SFTP SSH channel_open_session timed out; falling back"
                );
            }
        }
    }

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
                    None,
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

    let epoch = auth_cache_epoch();
    let (handle, used_agent, captured_password) =
        connect_fresh_and_authenticate(config, agent_forward_gate, event_log, on_output).await?;
    let handle = Arc::new(handle);
    let channel = tokio::time::timeout(Duration::from_secs(15), handle.channel_open_session())
        .await
        .map_err(|_| "Timed out opening SSH session channel".to_string())?
        .map_err(|err| format!("Failed to open SSH session channel: {err}"))?;

    let pool_ref = if used_agent && auth_cache_epoch() == epoch {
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
        captured_password,
    ))
}

/// Strip basic ANSI CSI escape sequences and control characters for structured connection log lines.
fn strip_ansi_for_log(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || c == '\n' {
            continue;
        }
        out.push(c);
    }
    sanitize_terminal_text(out.trim())
}

/// Returns `true` for authentication, host-key verification, or configuration errors that should
/// NOT be automatically retried (prevents fail2ban lockouts and repeated auth prompts).
pub(crate) fn is_non_retryable_ssh_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("authentication failed")
        || lower.contains("host key")
        || lower.contains("unknown server key")
        || lower.contains("revoked")
        || lower.contains("verification failed")
        || lower.contains("invalid ssh")
        || lower.contains("permission denied")
        || lower.contains("cancelled")
        || lower.contains("canceled")
        || lower.contains("too many authentication")
        || lower.contains("key mismatch")
}

fn push_log(logs: &mut Vec<String>, line: String) {
    if logs.len() < 64 && !line.is_empty() {
        logs.push(line);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ssh_session<F, C>(
    mut config: SshConfig,
    quiet_connecting: bool,
    mut cmd_rx: mpsc::UnboundedReceiver<SshCommand>,
    on_output: &mut F,
    on_connected: C,
    closed: &AtomicBool,
    event_log: Arc<Mutex<Vec<String>>>,
    live_handle: Arc<Mutex<Option<Arc<Handle<FjordClientHandler>>>>>,
) -> SessionExit
where
    F: FnMut(&[u8]),
    C: FnOnce(),
{
    let push_event = |msg: String| {
        record_ssh_event(&event_log, msg);
    };
    let snapshot_log = || -> Vec<String> { event_log.lock().clone() };

    if let Err(err) = config.validate() {
        let safe_err = sanitize_terminal_text(&err);
        push_event(format!("Invalid SSH target: {safe_err}"));
        if !quiet_connecting {
            emit_line(
                on_output,
                &format!("\x1b[31mInvalid SSH target:\x1b[0m {safe_err}\r\n"),
            );
        }
        return SessionExit::connection_failed(
            false,
            format!("Invalid SSH target: {safe_err}"),
            snapshot_log(),
        );
    }

    let target = sanitize_terminal_text(&config.display_target());
    push_event(format!(
        "Starting SSH connection to {}:{} as {} (policy: {:?}, keepalive: {}s)",
        sanitize_terminal_text(&config.host),
        config.port,
        sanitize_terminal_text(&config.username),
        config.host_key_policy,
        config.keepalive_interval_secs,
    ));
    if !quiet_connecting {
        emit_line(
            on_output,
            &format!("\x1b[36m[Fjord]\x1b[0m Connecting to \x1b[1m{target}\x1b[0m...\r\n"),
        );
    }

    let mut initial_size = config.size;
    let mut pending_writes: Vec<Vec<u8>> = Vec::new();
    let mut cancelled_while_connecting = false;

    // Capture connection/auth status lines into `event_log` (and forward to terminal output only
    // when not in quiet background auto-reconnect mode).
    let connect_log = Arc::clone(&event_log);
    let mut capture_connect_output = |chunk: &[u8]| {
        if !quiet_connecting {
            on_output(chunk);
        }
        if let Ok(text) = std::str::from_utf8(chunk) {
            for raw_line in text.lines() {
                let clean = strip_ansi_for_log(raw_line);
                if !clean.is_empty() {
                    record_ssh_event(&connect_log, clean);
                }
            }
        }
    };

    // Tunnel-only mode (`-N`): establish and maintain the SSH transport without opening a remote shell.
    if config.tunnel_only {
        let open_res = {
            let open_fut = acquire_pooled_session_with_log(
                &config,
                Some(Arc::clone(&event_log)),
                &mut capture_connect_output,
            );
            tokio::pin!(open_fut);
            loop {
                tokio::select! {
                    res = &mut open_fut => break Some(res),
                    cmd = cmd_rx.recv() => match cmd {
                        Some(SshCommand::Close) | None => {
                            cancelled_while_connecting = true;
                            break None;
                        }
                        Some(_) => {}
                    }
                }
            }
        };
        drop(config);
        if cancelled_while_connecting || closed.load(Ordering::Relaxed) {
            return SessionExit::closed_by_user();
        }
        let acquired = match open_res.expect("tunnel-only connect future resolved") {
            Ok(a) => a,
            Err(err) => {
                let safe_err = sanitize_terminal_text(&err);
                push_event(safe_err.clone());
                if !quiet_connecting {
                    emit_line(on_output, &format!("\x1b[31m{safe_err}\x1b[0m\r\n"));
                }
                let retryable = !is_non_retryable_ssh_error(&safe_err);
                return SessionExit::connection_failed(retryable, safe_err, snapshot_log());
            }
        };
        push_event("Tunnel-only SSH session active (-N, no remote shell)".to_string());
        if !quiet_connecting {
            emit_line(
                on_output,
                &format!(
                    "\x1b[32m[Fjord]\x1b[0m Connected to \x1b[1m{target}\x1b[0m (tunnel-only mode, no remote shell).\r\n\
                     \x1b[2mKeep this pane open to maintain active port forwards. Press Ctrl+C or close pane to disconnect.\x1b[0m\r\n"
                ),
            );
        }
        // Tunnel-only (-N) sessions intentionally do NOT expose `live_handle` to MCP exec/SFTP.
        on_connected();

        let mut user_closed_cleanly = false;
        let mut health_tick = tokio::time::interval(Duration::from_secs(1));
        health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = health_tick.tick() => {
                    if acquired.handle.is_closed() || closed.load(Ordering::Relaxed) {
                        break;
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(SshCommand::Write(bytes)) if bytes.contains(&0x03) => {
                        push_event("Tunnel-only session disconnected by Ctrl+C".to_string());
                        user_closed_cleanly = true;
                        break;
                    }
                    Some(SshCommand::Rekey) => {
                        push_event("Requested SSH transport rekey".to_string());
                        match tokio::time::timeout(
                            SSH_AUTH_RPC_TIMEOUT,
                            acquired.handle.rekey_soon(),
                        ).await {
                            Ok(Ok(())) => push_event("SSH transport rekey initiated".to_string()),
                            Ok(Err(err)) => push_event(format!("SSH rekey failed: {err}")),
                            Err(_) => push_event("SSH rekey request timed out".to_string()),
                        }
                    }
                    Some(SshCommand::Close) | None => {
                        user_closed_cleanly = true;
                        break;
                    }
                    Some(_) => {}
                }
            }
        }
        *live_handle.lock() = None;
        let transport_closed = acquired.handle.is_closed();
        if transport_closed {
            acquired.mark_broken();
        }
        acquired.release().await;
        if user_closed_cleanly || closed.load(Ordering::Relaxed) {
            return SessionExit::closed_by_user();
        }
        return SessionExit::disconnected(
            None,
            "SSH transport closed unexpectedly",
            snapshot_log(),
        );
    }

    let agent_gate_pair = config
        .forward_agent
        .then(|| AgentForwardGate::new(config.preferred_key_fingerprint.clone()));
    let agent_gate = agent_gate_pair.as_ref().map(|(g, _)| g.clone());
    let agent_cancel_tx = agent_gate_pair.map(|(_, tx)| tx);

    // Race connection + authentication against `SshCommand::Close` so closing a tab that is
    // connecting to an unreachable host cancels immediately instead of hanging until timeout.
    let open_res = {
        let open_fut = open_pooled_session_channel(
            &config,
            agent_gate.clone(),
            Some(Arc::clone(&event_log)),
            &mut capture_connect_output,
        );
        tokio::pin!(open_fut);
        loop {
            tokio::select! {
                res = &mut open_fut => break Some(res),
                cmd = cmd_rx.recv() => match cmd {
                    Some(SshCommand::Resize(sz)) => initial_size = sz,
                    Some(SshCommand::Write(bytes)) => {
                        if pending_writes.len() < 64 {
                            pending_writes.push(bytes);
                        }
                    }
                    Some(SshCommand::Signal(_)) | Some(SshCommand::Rekey) => {}
                    Some(SshCommand::Close) | None => {
                        cancelled_while_connecting = true;
                        break None;
                    }
                }
            }
        }
    };
    // Immediately drop & zeroize any password material (including jump-host passwords).
    config = config.without_password();

    if cancelled_while_connecting || closed.load(Ordering::Relaxed) {
        return SessionExit::closed_by_user();
    }

    let (acquired, mut channel) = match open_res.expect("connect future resolved") {
        Ok(pair) => pair,
        Err(err) => {
            let safe_err = sanitize_terminal_text(&err);
            push_event(safe_err.clone());
            if !quiet_connecting {
                emit_line(on_output, &format!("\x1b[31m{safe_err}\x1b[0m\r\n"));
            }
            let retryable = !is_non_retryable_ssh_error(&safe_err);
            return SessionExit::connection_failed(retryable, safe_err, snapshot_log());
        }
    };

    if acquired.reused {
        push_event("Opened multiplexed channel on existing SSH transport".to_string());
    } else {
        push_event(format!(
            "SSH transport established to {}:{}",
            sanitize_terminal_text(&config.host),
            config.port
        ));
    }

    info!(
        port = config.port,
        multiplexed = acquired.reused,
        "SSH channel open; starting remote session"
    );

    // Drain any queued resize/write/close that arrived right as the handshake finished.
    while let Ok(cmd) = cmd_rx.try_recv() {
        match cmd {
            SshCommand::Resize(sz) => initial_size = sz,
            SshCommand::Write(bytes) => {
                if pending_writes.len() < 64 {
                    pending_writes.push(bytes);
                }
            }
            SshCommand::Signal(_) | SshCommand::Rekey => {}
            SshCommand::Close => {
                let _ = channel.close().await;
                acquired.release().await;
                return SessionExit::closed_by_user();
            }
        }
    }

    // Pipeline RFC 4254 §8 / RFC 8160 PTY allocation (`IUTF8 = 1` for multibyte UTF-8 erase)
    // and RFC 4254 §6.4 environment hints (`COLORTERM`, UTF-8 `LANG`) with `want_reply=false`
    // before `request_shell(true)` / `exec(true, ...)` so we add zero extra network RTTs.
    match tokio::time::timeout(
        SSH_AUTH_RPC_TIMEOUT,
        channel.request_pty(
            false,
            &config.term,
            initial_size.cols.max(2) as u32,
            initial_size.rows.max(1) as u32,
            initial_size.pixel_width as u32,
            initial_size.pixel_height as u32,
            &[(Pty::IUTF8, 1)],
        ),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let safe_err = sanitize_terminal_text(&err.to_string());
            let summary = format!("Failed to allocate remote PTY: {safe_err}");
            push_event(summary.clone());
            if !quiet_connecting {
                emit_line(
                    on_output,
                    &format!("\x1b[31mFailed to allocate remote PTY:\x1b[0m {safe_err}\r\n"),
                );
            }
            acquired.mark_broken();
            acquired.release().await;
            return SessionExit::connection_failed(true, summary, snapshot_log());
        }
        Err(_) => {
            let summary = "Timed out allocating remote PTY.".to_string();
            push_event(summary.clone());
            if !quiet_connecting {
                emit_line(
                    on_output,
                    "\x1b[31mTimed out allocating remote PTY.\x1b[0m\r\n",
                );
            }
            acquired.mark_broken();
            acquired.release().await;
            return SessionExit::connection_failed(true, summary, snapshot_log());
        }
    }

    let _ = tokio::time::timeout(
        SSH_AUTH_RPC_TIMEOUT,
        channel.set_env(false, "COLORTERM", "truecolor"),
    )
    .await;
    if let Some(locale) = detect_utf8_locale_env() {
        let _ = tokio::time::timeout(
            SSH_AUTH_RPC_TIMEOUT,
            channel.set_env(false, "LANG", locale),
        )
        .await;
    }
    for (env_key, env_val) in &config.env_vars {
        if validate_ssh_env_var(env_key, env_val).is_ok() {
            let _ = tokio::time::timeout(
                SSH_AUTH_RPC_TIMEOUT,
                channel.set_env(false, env_key, env_val),
            )
            .await;
        }
    }
    if config.forward_agent {
        if let Some(ref gate) = agent_gate {
            gate.arm();
        }
        let _ = tokio::time::timeout(SSH_AUTH_RPC_TIMEOUT, channel.agent_forward(false)).await;
    }

    let startup_cmd = config
        .startup_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let start_result = if let Some(cmd) = startup_cmd {
        tokio::time::timeout(SSH_AUTH_RPC_TIMEOUT, channel.exec(true, cmd.as_bytes())).await
    } else {
        tokio::time::timeout(SSH_AUTH_RPC_TIMEOUT, channel.request_shell(true)).await
    };
    match start_result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let safe_err = sanitize_terminal_text(&err.to_string());
            let what = if startup_cmd.is_some() {
                "remote command"
            } else {
                "remote shell"
            };
            let summary = format!("Failed to start {what}: {safe_err}");
            push_event(summary.clone());
            if !quiet_connecting {
                emit_line(
                    on_output,
                    &format!("\x1b[31mFailed to start {what}:\x1b[0m {safe_err}\r\n"),
                );
            }
            acquired.mark_broken();
            acquired.release().await;
            return SessionExit::connection_failed(true, summary, snapshot_log());
        }
        Err(_) => {
            let what = if startup_cmd.is_some() {
                "remote command"
            } else {
                "remote shell"
            };
            let summary = format!("Timed out starting {what}.");
            push_event(summary.clone());
            if !quiet_connecting {
                emit_line(
                    on_output,
                    &format!("\x1b[31mTimed out starting {what}.\x1b[0m\r\n"),
                );
            }
            acquired.mark_broken();
            acquired.release().await;
            return SessionExit::connection_failed(true, summary, snapshot_log());
        }
    }

    let mode_desc = if startup_cmd.is_some() {
        "Started remote startup command (with PTY)"
    } else {
        "Interactive shell started"
    };
    push_event(format!(
        "{mode_desc} (TERM={}, {}x{}, SetEnv={}, ForwardAgent={})",
        sanitize_terminal_text(&config.term),
        initial_size.cols.max(2),
        initial_size.rows.max(1),
        config.env_vars.len(),
        if config.forward_agent { "on" } else { "off" },
    ));
    *live_handle.lock() = Some(Arc::clone(&acquired.handle));
    on_connected();

    let mut write_timed_out = false;
    for bytes in pending_writes {
        if !matches!(
            tokio::time::timeout(SSH_DATA_WRITE_TIMEOUT, channel.data(bytes.as_slice())).await,
            Ok(Ok(()))
        ) {
            write_timed_out = true;
            break;
        }
    }

    let mut exit_code: Option<u32> = None;
    let mut exit_signal: Option<String> = None;
    let mut eof_deadline: Option<tokio::time::Instant> = None;

    if !write_timed_out {
        loop {
            tokio::select! {
                () = async {
                    match eof_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // Server sent EOF without a subsequent CLOSE within the grace window.
                    break;
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            on_output(data.as_ref());
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            on_output(data.as_ref());
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            push_event(format!("Remote process exited with status {exit_status}"));
                            exit_code = Some(exit_status);
                        }
                        Some(ChannelMsg::ExitSignal {
                            signal_name,
                            core_dumped,
                            error_message,
                            ..
                        }) => {
                            let sig = format_ssh_signal(&signal_name);
                            let dumped = if core_dumped { " (core dumped)" } else { "" };
                            let detail = sanitize_terminal_text(&error_message);
                            if detail.is_empty() {
                                push_event(format!("Remote process terminated by SIG{sig}{dumped}"));
                            } else {
                                push_event(format!(
                                    "Remote process terminated by SIG{sig}{dumped}: {detail}"
                                ));
                            }
                            exit_signal = Some(sig);
                        }
                        Some(ChannelMsg::Eof) => {
                            // RFC 4254 §6.10: servers commonly send `SSH_MSG_CHANNEL_EOF`
                            // before `exit-status` / `exit-signal` and `SSH_MSG_CHANNEL_CLOSE`.
                            // Keep reading briefly so clean exits are not misclassified as drops.
                            if eof_deadline.is_none() {
                                eof_deadline =
                                    Some(tokio::time::Instant::now() + SSH_EOF_CLOSE_GRACE);
                            }
                        }
                        Some(ChannelMsg::Close) | None => {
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
                            let mut deferred_signals: Vec<SshSignal> = Vec::new();
                            let mut deferred_rekey = false;
                            let mut should_close = false;
                            while bytes.len() < 32 * 1024 {
                                match cmd_rx.try_recv() {
                                    Ok(SshCommand::Write(more)) => bytes.extend_from_slice(&more),
                                    Ok(SshCommand::Resize(sz)) => deferred_resize = Some(sz),
                                    Ok(SshCommand::Signal(sig)) => deferred_signals.push(sig),
                                    Ok(SshCommand::Rekey) => deferred_rekey = true,
                                    Ok(SshCommand::Close) => {
                                        should_close = true;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if !matches!(
                                tokio::time::timeout(
                                    SSH_DATA_WRITE_TIMEOUT,
                                    channel.data(bytes.as_slice()),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                write_timed_out = true;
                                break;
                            }
                            if let Some(sz) = deferred_resize
                                && !matches!(
                                    tokio::time::timeout(
                                        SSH_DATA_WRITE_TIMEOUT,
                                        channel.window_change(
                                            sz.cols.max(2) as u32,
                                            sz.rows.max(1) as u32,
                                            sz.pixel_width as u32,
                                            sz.pixel_height as u32,
                                        ),
                                    )
                                    .await,
                                    Ok(Ok(()))
                                )
                            {
                                write_timed_out = true;
                                break;
                            }
                            for sig in deferred_signals {
                                push_event(format!("Sent {} to remote SSH channel", sig.as_name()));
                                if !matches!(
                                    tokio::time::timeout(
                                        SSH_DATA_WRITE_TIMEOUT,
                                        channel.signal(to_russh_signal(sig)),
                                    )
                                    .await,
                                    Ok(Ok(()))
                                ) {
                                    write_timed_out = true;
                                    break;
                                }
                            }
                            if deferred_rekey {
                                push_event("Requested SSH transport rekey".to_string());
                                match tokio::time::timeout(
                                    SSH_AUTH_RPC_TIMEOUT,
                                    acquired.handle.rekey_soon(),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {
                                        push_event("SSH transport rekey initiated".to_string());
                                    }
                                    Ok(Err(err)) => {
                                        push_event(format!("SSH rekey failed: {err}"));
                                    }
                                    Err(_) => {
                                        push_event("SSH rekey request timed out".to_string());
                                    }
                                }
                            }
                            if write_timed_out {
                                break;
                            }
                            if should_close {
                                let _ = tokio::time::timeout(
                                    SSH_CHANNEL_CLOSE_TIMEOUT,
                                    channel.eof(),
                                )
                                .await;
                                let _ = tokio::time::timeout(
                                    SSH_CHANNEL_CLOSE_TIMEOUT,
                                    channel.close(),
                                )
                                .await;
                                break;
                            }
                        }
                        Some(SshCommand::Resize(sz)) => {
                            if !matches!(
                                tokio::time::timeout(
                                    SSH_DATA_WRITE_TIMEOUT,
                                    channel.window_change(
                                        sz.cols.max(2) as u32,
                                        sz.rows.max(1) as u32,
                                        sz.pixel_width as u32,
                                        sz.pixel_height as u32,
                                    ),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                write_timed_out = true;
                                break;
                            }
                        }
                        Some(SshCommand::Signal(sig)) => {
                            push_event(format!("Sent {} to remote SSH channel", sig.as_name()));
                            if !matches!(
                                tokio::time::timeout(
                                    SSH_DATA_WRITE_TIMEOUT,
                                    channel.signal(to_russh_signal(sig)),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                write_timed_out = true;
                                break;
                            }
                        }
                        Some(SshCommand::Rekey) => {
                            push_event("Requested SSH transport rekey".to_string());
                            match tokio::time::timeout(
                                SSH_AUTH_RPC_TIMEOUT,
                                acquired.handle.rekey_soon(),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    push_event("SSH transport rekey initiated".to_string());
                                }
                                Ok(Err(err)) => {
                                    push_event(format!("SSH rekey failed: {err}"));
                                }
                                Err(_) => {
                                    push_event("SSH rekey request timed out".to_string());
                                }
                            }
                        }
                        Some(SshCommand::Close) | None => {
                            let _ = tokio::time::timeout(
                                SSH_CHANNEL_CLOSE_TIMEOUT,
                                channel.eof(),
                            )
                            .await;
                            let _ = tokio::time::timeout(
                                SSH_CHANNEL_CLOSE_TIMEOUT,
                                channel.close(),
                            )
                            .await;
                            break;
                        }
                    }
                }
            }

            if closed.load(Ordering::Relaxed) {
                break;
            }
        }
    }

    // Immediately disarm and cancel any forwarded SSH agent relay tasks once the shell exits.
    if let Some(ref gate) = agent_gate {
        gate.disarm();
    }
    if let Some(tx) = agent_cancel_tx {
        let _ = tx.send(true);
    }

    *live_handle.lock() = None;
    let transport_closed = acquired.handle.is_closed();
    if transport_closed || write_timed_out {
        acquired.mark_broken();
    }
    acquired.release().await;

    classify_ssh_session_exit(
        closed.load(Ordering::Relaxed),
        exit_code,
        exit_signal,
        write_timed_out,
        transport_closed,
        snapshot_log(),
    )
}

fn classify_ssh_session_exit(
    closed_by_user: bool,
    exit_code: Option<u32>,
    exit_signal: Option<String>,
    write_timed_out: bool,
    transport_closed: bool,
    mut log_lines: Vec<String>,
) -> SessionExit {
    if closed_by_user {
        return SessionExit::closed_by_user();
    }

    if exit_code.is_some() && exit_signal.is_none() && !write_timed_out {
        return SessionExit {
            code: exit_code,
            signal: None,
            kind: SessionExitKind::Clean,
            error_summary: None,
            log_lines,
        };
    }

    let reason = if let Some(ref sig) = exit_signal {
        format!("Remote session terminated by SIG{sig}")
    } else if write_timed_out {
        "Connection timed out while sending input (network unresponsive)".to_string()
    } else if transport_closed {
        "Connection closed by remote host or network interrupted".to_string()
    } else {
        "Remote SSH channel closed unexpectedly".to_string()
    };
    push_log(&mut log_lines, reason.clone());

    SessionExit::disconnected(exit_signal, reason, log_lines)
}

fn to_russh_signal(sig: SshSignal) -> Sig {
    match sig {
        SshSignal::Int => Sig::INT,
        SshSignal::Term => Sig::TERM,
        SshSignal::Kill => Sig::KILL,
        SshSignal::Hup => Sig::HUP,
        SshSignal::Quit => Sig::QUIT,
        SshSignal::Usr1 => Sig::USR1,
        SshSignal::Usr2 => Sig::Custom("USR2".to_string()),
    }
}

fn format_ssh_signal(sig: &Sig) -> String {
    match sig {
        Sig::ABRT => "ABRT".to_string(),
        Sig::ALRM => "ALRM".to_string(),
        Sig::FPE => "FPE".to_string(),
        Sig::HUP => "HUP".to_string(),
        Sig::ILL => "ILL".to_string(),
        Sig::INT => "INT".to_string(),
        Sig::KILL => "KILL".to_string(),
        Sig::PIPE => "PIPE".to_string(),
        Sig::QUIT => "QUIT".to_string(),
        Sig::SEGV => "SEGV".to_string(),
        Sig::TERM => "TERM".to_string(),
        Sig::USR1 => "USR1".to_string(),
        Sig::Custom(name) => {
            let clean = sanitize_terminal_text(name);
            if clean.is_empty() {
                "UNKNOWN".to_string()
            } else {
                clean
            }
        }
    }
}

/// Detect a safe UTF-8 locale value from the local environment for RFC 4254 `env` forwarding.
fn detect_utf8_locale_env() -> Option<String> {
    let raw = std::env::var("LANG")
        .or_else(|_| std::env::var("LC_CTYPE"))
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    (upper.contains("UTF-8") || upper.contains("UTF8")).then(|| trimmed.to_string())
}

fn identity_fingerprint(identity: &AgentIdentity) -> String {
    crate::agent::agent_identity_fingerprint(identity)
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

/// Returns `Ok((true, None))` if authenticated via SSH agent alone (eligible for connection pooling),
/// or `Ok((false, captured_password))` if password or interactive MFA was used.
async fn authenticate<F>(
    session: &mut Handle<FjordClientHandler>,
    config: &SshConfig,
    status_rx: &mut mpsc::Receiver<String>,
    on_output: &mut F,
) -> Result<(bool, Option<Zeroizing<String>>), String>
where
    F: FnMut(&[u8]),
{
    let auth_epoch = auth_cache_epoch();
    let try_agent = matches!(config.auth, SshAuth::Agent | SshAuth::AgentOrPassword(_));
    let password = match &config.auth {
        SshAuth::Password(p) | SshAuth::AgentOrPassword(p) if !p.is_empty() => Some(p.as_str()),
        _ => None,
    };

    let mut agent_notes: Vec<String> = Vec::new();
    let preferred_fp = lookup_key_hint(&config.host, config.port, &config.username);
    let mut partial_remaining: Option<MethodSet> = None;
    let mut last_remaining: Option<MethodSet> = None;

    // 1. If a decrypted Vault SSH private key is configured for this host, try it first before
    //    probing external SSH agents or falling back to password/MFA.
    if let Some(ref pem) = config.private_key_pem
        && !pem.as_str().trim().is_empty()
    {
        match russh::keys::decode_secret_key(pem.as_str().trim(), None) {
            Ok(priv_key) => {
                let best_rsa_hash = if priv_key.algorithm().is_rsa() {
                    tokio::time::timeout(
                        SSH_AUTH_RPC_TIMEOUT,
                        session.best_supported_rsa_hash(),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten()
                    .flatten()
                } else {
                    None
                };
                if priv_key.algorithm().is_rsa() && best_rsa_hash.is_none() {
                    agent_notes.push(
                        "Vault RSA key skipped: server does not advertise SHA-2 RSA signatures"
                            .to_string(),
                    );
                } else {
                    let fp = priv_key
                        .public_key()
                        .fingerprint(russh::keys::HashAlg::Sha256)
                        .to_string();
                    emit_line(on_output, "\x1b[2mTrying Vault SSH key...\x1b[0m\r\n");
                    let key_with_alg = russh::keys::PrivateKeyWithHashAlg::new(
                        Arc::new(priv_key),
                        best_rsa_hash,
                    );
                    let res = tokio::time::timeout(
                        SSH_AUTH_RPC_TIMEOUT,
                        session.authenticate_publickey(&config.username, key_with_alg),
                    )
                    .await;
                    while let Ok(msg) = status_rx.try_recv() {
                        emit_line(on_output, &msg);
                    }
                    match res {
                        Ok(Ok(AuthResult::Success)) => {
                            if auth_cache_epoch() == auth_epoch {
                                cache_key_hint(&config.host, config.port, &config.username, fp);
                            }
                            return Ok((true, None));
                        }
                        Ok(Ok(AuthResult::Failure {
                            remaining_methods,
                            partial_success: true,
                        })) => {
                            if auth_cache_epoch() == auth_epoch {
                                cache_key_hint(&config.host, config.port, &config.username, fp);
                            }
                            emit_line(
                                on_output,
                                "\x1b[2mVault SSH key accepted; server requires additional authentication...\x1b[0m\r\n",
                            );
                            partial_remaining = Some(remaining_methods);
                        }
                        Ok(Ok(AuthResult::Failure {
                            remaining_methods,
                            partial_success: false,
                        })) => {
                            last_remaining = Some(remaining_methods);
                            agent_notes.push(format!("Vault SSH key ({fp}) was rejected by server"));
                        }
                        Ok(Err(err)) => {
                            agent_notes.push(format!("Vault SSH key auth error: {err}"));
                        }
                        Err(_) => {
                            agent_notes.push("Vault SSH key auth timed out".to_string());
                        }
                    }
                }
            }
            Err(err) => {
                agent_notes.push(format!("Vault SSH key could not be decoded: {err}"));
            }
        }
    }

    if try_agent && partial_remaining.is_none() {
        let endpoints = if let Some(ref sock_path) = config.agent_socket_override {
            vec![crate::agent::AgentEndpoint {
                kind: crate::agent::AgentKind::SystemEnv,
                address: sock_path.to_string_lossy().into_owned(),
            }]
        } else {
            discover_agent_endpoints()
        };
        if endpoints.is_empty() {
            agent_notes.push("No local SSH agent socket/pipe found".to_string());
        } else {
            let best_rsa_hash = tokio::time::timeout(
                SSH_AUTH_RPC_TIMEOUT,
                session.best_supported_rsa_hash(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .flatten();

            'agent_loop: for endpoint in &endpoints {
                let mut agent = match tokio::time::timeout(
                    AGENT_FORWARD_CONNECT_TIMEOUT,
                    connect_agent(endpoint),
                )
                .await
                {
                    Ok(Ok(client)) => client,
                    Ok(Err(err)) => {
                        debug!(%endpoint, "could not connect to agent: {err}");
                        agent_notes.push(format!("{endpoint}: {err}"));
                        continue;
                    }
                    Err(_) => {
                        agent_notes.push(format!("{endpoint}: agent connect timed out"));
                        continue;
                    }
                };

                let mut identities = match tokio::time::timeout(
                    SSH_AUTH_RPC_TIMEOUT,
                    agent.request_identities(),
                )
                .await
                {
                    Ok(Ok(ids)) => ids,
                    Ok(Err(err)) => {
                        agent_notes.push(format!("{endpoint}: failed to list keys ({err})"));
                        continue;
                    }
                    Err(_) => {
                        agent_notes.push(format!("{endpoint}: listing keys timed out"));
                        continue;
                    }
                };

                if identities.is_empty() {
                    agent_notes.push(format!("{endpoint}: no keys available"));
                    continue;
                }

                // When the user pinned a specific SSH key for this host (e.g. from 1Password),
                // offer ONLY that exact key so we never hit server MaxAuthTries or prompt for
                // unrelated keys.
                if let Some(pinned_fp) = config
                    .preferred_key_fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    identities.retain(|id| identity_fingerprint(id) == pinned_fp);
                    if identities.is_empty() {
                        agent_notes.push(format!(
                            "{endpoint}: pinned SSH key ({pinned_fp}) not found"
                        ));
                        continue;
                    }
                } else {
                    // Try the last-accepted key for this host first to avoid N-1 extra auth RTTs.
                    prioritize_by_fingerprint(
                        &mut identities,
                        preferred_fp.as_deref(),
                        identity_fingerprint,
                    );
                }

                emit_line(
                    on_output,
                    &format!("\x1b[2mTrying {endpoint}...\x1b[0m\r\n"),
                );

                for identity in identities {
                    let fp = identity_fingerprint(&identity);
                    let result = match identity {
                        AgentIdentity::PublicKey { key, comment } => {
                            debug!(%endpoint, %comment, alg = %key.algorithm(), "trying agent public key");
                            let hash_alg = if key.algorithm().is_rsa() {
                                let Some(sha2_hash) = best_rsa_hash else {
                                    debug!(%endpoint, "skipping RSA key because server does not advertise SHA-2 RSA signatures");
                                    continue;
                                };
                                Some(sha2_hash)
                            } else {
                                None
                            };
                            tokio::time::timeout(
                                SSH_AGENT_SIGN_TIMEOUT,
                                session.authenticate_publickey_with(
                                    &config.username,
                                    key,
                                    hash_alg,
                                    &mut agent,
                                ),
                            )
                            .await
                        }
                        AgentIdentity::Certificate {
                            certificate,
                            comment,
                        } => {
                            debug!(%endpoint, %comment, "trying agent OpenSSH certificate");
                            let hash_alg = if certificate.algorithm().is_rsa() {
                                let Some(sha2_hash) = best_rsa_hash else {
                                    debug!(%endpoint, "skipping RSA certificate because server does not advertise SHA-2 RSA signatures");
                                    continue;
                                };
                                Some(sha2_hash)
                            } else {
                                None
                            };
                            tokio::time::timeout(
                                SSH_AGENT_SIGN_TIMEOUT,
                                session.authenticate_certificate_with(
                                    &config.username,
                                    certificate,
                                    hash_alg,
                                    &mut agent,
                                ),
                            )
                            .await
                        }
                    };

                    while let Ok(msg) = status_rx.try_recv() {
                        emit_line(on_output, &msg);
                    }

                    match result {
                        Ok(Ok(AuthResult::Success)) => {
                            if auth_cache_epoch() == auth_epoch {
                                cache_key_hint(&config.host, config.port, &config.username, fp);
                            }
                            return Ok((true, None));
                        }
                        Ok(Ok(AuthResult::Failure {
                            remaining_methods,
                            partial_success: true,
                        })) => {
                            // RFC 4252 §5.1 partial success: public key accepted, server requires a
                            // second authentication factor (e.g. keyboard-interactive TOTP/MFA).
                            if auth_cache_epoch() == auth_epoch {
                                cache_key_hint(&config.host, config.port, &config.username, fp);
                            }
                            emit_line(
                                on_output,
                                "\x1b[2mPublic key accepted; server requires additional authentication...\x1b[0m\r\n",
                            );
                            partial_remaining = Some(remaining_methods);
                            break 'agent_loop;
                        }
                        Ok(Ok(AuthResult::Failure {
                            remaining_methods,
                            partial_success: false,
                        })) => {
                            let still_allows_pubkey =
                                remaining_methods.contains(&MethodKind::PublicKey);
                            last_remaining = Some(remaining_methods);
                            // If the server does not allow publickey auth at all, stop immediately
                            // so we do not burn MaxAuthTries before password/MFA auth runs.
                            if !still_allows_pubkey {
                                break 'agent_loop;
                            }
                            continue;
                        }
                        Ok(Err(err)) => {
                            debug!("agent signing declined or failed: {err}");
                            agent_notes.push(format!("{endpoint}: {err}"));
                            if session.is_closed() {
                                break 'agent_loop;
                            }
                        }
                        Err(_) => {
                            debug!("agent publickey authentication timed out");
                            agent_notes.push(format!("{endpoint}: signing timed out"));
                            break 'agent_loop;
                        }
                    }
                }
            }
        }
    }

    let is_mfa_second_factor = partial_remaining.is_some();
    let advertised = partial_remaining.as_ref().or(last_remaining.as_ref());
    let allow_password = advertised.is_none_or(|methods| methods.contains(&MethodKind::Password));
    let allow_kbd_int =
        advertised.is_none_or(|methods| methods.contains(&MethodKind::KeyboardInteractive));
    let has_ui_prompt = KEYBOARD_INTERACTIVE_HANDLER
        .get()
        .is_some_and(|slot| slot.lock().is_some());

    if allow_password
        && let Some(pwd) = password
    {
        emit_line(
            on_output,
            "\x1b[2mAuthenticating with password...\x1b[0m\r\n",
        );
        match tokio::time::timeout(
            SSH_AUTH_RPC_TIMEOUT,
            session.authenticate_password(&config.username, pwd),
        )
        .await
        {
            Ok(Ok(AuthResult::Success)) => return Ok((false, None)),
            Ok(Ok(AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            })) => {
                emit_line(
                    on_output,
                    "\x1b[2mPassword accepted; server requires additional authentication...\x1b[0m\r\n",
                );
                if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    match try_keyboard_interactive(
                        session,
                        config,
                        None,
                        true,
                        status_rx,
                        on_output,
                    )
                    .await
                    {
                        KbdIntOutcome::Success(captured) => return Ok((false, captured)),
                        KbdIntOutcome::PartialSuccess { .. } | KbdIntOutcome::Failed => {}
                    }
                }
                return Err("Server rejected second-factor authentication".to_string());
            }
            Ok(Ok(AuthResult::Failure {
                remaining_methods,
                partial_success: false,
            })) => {
                // Only fall back to keyboard-interactive when the server's latest USERAUTH_FAILURE
                // explicitly advertises it (avoid burning MaxAuthTries on password-only servers).
                if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    match try_keyboard_interactive(
                        session,
                        config,
                        Some(pwd),
                        is_mfa_second_factor,
                        status_rx,
                        on_output,
                    )
                    .await
                    {
                        KbdIntOutcome::Success(captured) => return Ok((false, captured)),
                        KbdIntOutcome::PartialSuccess {
                            remaining_methods: next_methods,
                            captured_password,
                        } => {
                            emit_line(
                                on_output,
                                "\x1b[2mFirst factor accepted; server requires additional authentication...\x1b[0m\r\n",
                            );
                            if next_methods.contains(&MethodKind::KeyboardInteractive)
                                && let KbdIntOutcome::Success(second_captured) =
                                    try_keyboard_interactive(
                                        session,
                                        config,
                                        None,
                                        true,
                                        status_rx,
                                        on_output,
                                    )
                                    .await
                            {
                                return Ok((false, captured_password.or(second_captured)));
                            }
                            return Err("Server rejected second-factor authentication".to_string());
                        }
                        KbdIntOutcome::Failed => {}
                    }
                }
                return Err("Server rejected password authentication".to_string());
            }
            Ok(Err(err)) => return Err(err.to_string()),
            Err(_) => return Err("Password authentication timed out".to_string()),
        }
    }

    // Handle RFC 4256 keyboard-interactive (MFA after publickey partial success, saved password
    // on PAM servers that disable plain `password` auth, or interactive UI challenges).
    if allow_kbd_int
        && (is_mfa_second_factor || has_ui_prompt || password.is_some())
        && !session.is_closed()
    {
        match try_keyboard_interactive(
            session,
            config,
            password.filter(|_| !is_mfa_second_factor),
            is_mfa_second_factor,
            status_rx,
            on_output,
        )
        .await
        {
            KbdIntOutcome::Success(captured) => return Ok((false, captured)),
            KbdIntOutcome::PartialSuccess {
                remaining_methods,
                captured_password,
            } => {
                emit_line(
                    on_output,
                    "\x1b[2mFirst factor accepted; server requires additional authentication...\x1b[0m\r\n",
                );
                if remaining_methods.contains(&MethodKind::KeyboardInteractive)
                    && let KbdIntOutcome::Success(second_captured) = try_keyboard_interactive(
                        session,
                        config,
                        None,
                        true,
                        status_rx,
                        on_output,
                    )
                    .await
                {
                    return Ok((false, captured_password.or(second_captured)));
                }
                return Err(
                    "Additional authentication (keyboard-interactive / MFA) failed or was cancelled"
                        .to_string(),
                );
            }
            KbdIntOutcome::Failed => {
                if is_mfa_second_factor {
                    return Err("Additional authentication (keyboard-interactive / MFA) failed or was cancelled".to_string());
                }
                if password.is_some() {
                    return Err("Server rejected password authentication".to_string());
                }
            }
        }
    }

    // Handle servers that allow plain SSH `password` authentication while disabling
    // `keyboard-interactive` (common on Ubuntu, Debian, Alpine, and container OpenSSH setups).
    if allow_password
        && password.is_none()
        && has_ui_prompt
        && !session.is_closed()
    {
        emit_line(
            on_output,
            "\x1b[2mAuthenticating with password...\x1b[0m\r\n",
        );
        for attempt in 0..3u8 {
            let instructions = if attempt == 0 {
                String::new()
            } else {
                "Permission denied, please try again.".to_string()
            };
            let Some(reply) = prompt_keyboard_interactive_ui(
                &config.host,
                config.port,
                &config.username,
                String::new(),
                instructions,
                vec![AuthPromptField {
                    prompt: "Password:".to_string(),
                    echo: false,
                }],
                true,
            )
            .await
            else {
                return Err("Password authentication cancelled".to_string());
            };
            let Some(entered_pwd) = reply.answers.into_iter().next() else {
                return Err("Password authentication cancelled".to_string());
            };
            match tokio::time::timeout(
                SSH_AUTH_RPC_TIMEOUT,
                session.authenticate_password(&config.username, entered_pwd.as_str()),
            )
            .await
            {
                Ok(Ok(AuthResult::Success)) => {
                    if reply.save_password && !entered_pwd.is_empty() {
                        notify_password_save(
                            &config.host,
                            config.port,
                            &config.username,
                            entered_pwd.clone(),
                        );
                    }
                    return Ok((false, Some(entered_pwd)));
                }
                Ok(Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success: true,
                })) => {
                    if reply.save_password && !entered_pwd.is_empty() {
                        notify_password_save(
                            &config.host,
                            config.port,
                            &config.username,
                            entered_pwd.clone(),
                        );
                    }
                    emit_line(
                        on_output,
                        "\x1b[2mPassword accepted; server requires additional authentication...\x1b[0m\r\n",
                    );
                    if remaining_methods.contains(&MethodKind::KeyboardInteractive)
                        && matches!(
                            try_keyboard_interactive(
                                session,
                                config,
                                None,
                                true,
                                status_rx,
                                on_output,
                            )
                            .await,
                            KbdIntOutcome::Success(_)
                        )
                    {
                        return Ok((false, Some(entered_pwd)));
                    }
                    return Err("Server rejected second-factor authentication".to_string());
                }
                Ok(Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success: false,
                })) => {
                    if !remaining_methods.contains(&MethodKind::Password) || session.is_closed() {
                        return Err("Server rejected password authentication".to_string());
                    }
                    continue;
                }
                Ok(Err(err)) => return Err(err.to_string()),
                Err(_) => return Err("Password authentication timed out".to_string()),
            }
        }
        return Err("Server rejected password authentication".to_string());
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

fn looks_like_otp_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("verification")
        || lower.contains("code")
        || lower.contains("token")
        || lower.contains("otp")
        || lower.contains("duo")
        || lower.contains("authenticator")
        || lower.contains("passcode")
        || lower.contains("yubikey")
        || lower.contains("mfa")
        || lower.contains("2fa")
        || lower.contains("pin")
}

/// Allowlist check: only auto-answer a saved password for prompts that explicitly ask for a
/// password/passphrase (and never look like an OTP/PIN/MFA challenge).
fn looks_like_password_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    (lower.contains("password") || lower.contains("passphrase")) && !looks_like_otp_prompt(&lower)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

enum KbdIntOutcome {
    Success(Option<Zeroizing<String>>),
    PartialSuccess {
        remaining_methods: MethodSet,
        captured_password: Option<Zeroizing<String>>,
    },
    Failed,
}

async fn try_keyboard_interactive<F>(
    session: &mut Handle<FjordClientHandler>,
    config: &SshConfig,
    saved_password: Option<&str>,
    is_mfa_second_factor: bool,
    status_rx: &mut mpsc::Receiver<String>,
    on_output: &mut F,
) -> KbdIntOutcome
where
    F: FnMut(&[u8]),
{
    let mut response = match tokio::time::timeout(
        SSH_AUTH_RPC_TIMEOUT,
        session.authenticate_keyboard_interactive_start(&config.username, None),
    )
    .await
    {
        Ok(Ok(res)) => res,
        _ => return KbdIntOutcome::Failed,
    };

    let mut used_saved_password = false;
    let mut entered_password: Option<(Zeroizing<String>, bool)> = None;

    for _ in 0..MAX_KBD_INT_ROUNDS {
        while let Ok(msg) = status_rx.try_recv() {
            emit_line(on_output, &msg);
        }
        match response {
            client::KeyboardInteractiveAuthResponse::Success => {
                let captured = entered_password.take().map(|(pwd, save)| {
                    if save {
                        notify_password_save(
                            &config.host,
                            config.port,
                            &config.username,
                            pwd.clone(),
                        );
                    }
                    pwd
                });
                return KbdIntOutcome::Success(captured);
            }
            client::KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success: true,
            } => {
                let captured = entered_password.take().map(|(pwd, save)| {
                    if save {
                        notify_password_save(
                            &config.host,
                            config.port,
                            &config.username,
                            pwd.clone(),
                        );
                    }
                    pwd
                });
                return KbdIntOutcome::PartialSuccess {
                    remaining_methods,
                    captured_password: captured,
                };
            }
            client::KeyboardInteractiveAuthResponse::Failure {
                partial_success: false,
                ..
            } => return KbdIntOutcome::Failed,
            client::KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                if prompts.len() > 8 {
                    return KbdIntOutcome::Failed;
                }
                let safe_name =
                    truncate_utf8_bytes(&sanitize_terminal_text(&name), MAX_KBD_INT_NAME_BYTES);
                let safe_instructions = sanitize_auth_banner(&instructions);

                // RFC 4256 §3.3: servers may send an informational round with 0 prompts.
                if prompts.is_empty() {
                    if !safe_name.is_empty() {
                        emit_line(on_output, &format!("\x1b[2m{safe_name}\x1b[0m\r\n"));
                    }
                    if !safe_instructions.is_empty() {
                        emit_line(on_output, &format!("\x1b[2m{safe_instructions}\x1b[0m"));
                    }
                    match tokio::time::timeout(
                        SSH_AUTH_RPC_TIMEOUT,
                        session.authenticate_keyboard_interactive_respond(Vec::new()),
                    )
                    .await
                    {
                        Ok(Ok(next)) => {
                            response = next;
                            continue;
                        }
                        _ => return KbdIntOutcome::Failed,
                    }
                }

                // Allowlist: true only for a single masked password prompt (never an OTP/2FA challenge).
                let is_password_prompt = !is_mfa_second_factor
                    && prompts.len() == 1
                    && !prompts[0].echo
                    && looks_like_password_prompt(&prompts[0].prompt);

                // Auto-answer a single non-echo prompt once only when it explicitly asks for a
                // password (allowlist) and never looks like an OTP/PIN/MFA challenge.
                let can_auto_answer =
                    is_password_prompt && !used_saved_password && saved_password.is_some();

                let answers: Vec<String> = if can_auto_answer {
                    used_saved_password = true;
                    vec![saved_password.unwrap_or_default().to_string()]
                } else {
                    let fields: Vec<AuthPromptField> = prompts
                        .iter()
                        .map(|p| AuthPromptField {
                            prompt: truncate_utf8_bytes(
                                &sanitize_terminal_text(&p.prompt),
                                MAX_KBD_INT_PROMPT_BYTES,
                            ),
                            echo: p.echo,
                        })
                        .collect();
                    emit_line(
                        on_output,
                        if is_password_prompt {
                            "\x1b[2mAuthenticating with password...\x1b[0m\r\n"
                        } else {
                            "\x1b[2mAuthenticating via server challenge...\x1b[0m\r\n"
                        },
                    );
                    let Some(reply) = prompt_keyboard_interactive_ui(
                        &config.host,
                        config.port,
                        &config.username,
                        safe_name,
                        safe_instructions.replace("\r\n", "\n"),
                        fields,
                        is_password_prompt,
                    )
                    .await
                    else {
                        return KbdIntOutcome::Failed;
                    };
                    if reply.answers.len() != prompts.len() {
                        return KbdIntOutcome::Failed;
                    }
                    if is_password_prompt
                        && let Some(first) = reply.answers.first()
                        && !first.is_empty()
                    {
                        entered_password = Some((first.clone(), reply.save_password));
                    }
                    reply.answers.into_iter().map(|z| z.to_string()).collect()
                };

                match tokio::time::timeout(
                    SSH_AUTH_RPC_TIMEOUT,
                    session.authenticate_keyboard_interactive_respond(answers),
                )
                .await
                {
                    Ok(Ok(next)) => response = next,
                    _ => return KbdIntOutcome::Failed,
                }
            }
        }
    }

    KbdIntOutcome::Failed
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
        let _guard = AUTH_EPOCH_TEST_LOCK.lock();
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

    #[test]
    fn hardened_crypto_policy_excludes_legacy_sha1_and_compression() {
        let plain = hardened_preferred(false, &[]);
        assert!(plain.host_key_certificates.is_empty());
        assert!(!plain.key.contains(&Algorithm::Rsa { hash: None }));
        assert!(plain.key.contains(&Algorithm::Ed25519));
        assert!(plain.key.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }));
        assert_eq!(plain.compression.as_ref(), &[compression::NONE]);
        assert!(plain.mac.contains(&mac::HMAC_SHA512_ETM));
        assert!(!plain.mac.contains(&mac::HMAC_SHA256));
        assert!(plain.kex.contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT));

        let with_certs = hardened_preferred(true, &[]);
        assert!(!with_certs.host_key_certificates.is_empty());
        assert!(with_certs.host_key_certificates.contains(&Algorithm::Ed25519));

        // RFC 4253 §9 explicit rekey limits (1 GiB / 1 hour).
        let cfg = build_client_config(30, false, &[]);
        assert_eq!(cfg.limits.rekey_write_limit, 1 << 30);
        assert_eq!(cfg.limits.rekey_read_limit, 1 << 30);
        assert_eq!(cfg.limits.rekey_time_limit, Duration::from_secs(3600));

        // ForwardAgent sessions are excluded from connection pooling so closing the terminal
        // immediately terminates remote access to the local SSH agent.
        let plain_ssh = SshConfig::parse_target("alice@prod.example.com").unwrap();
        let mut fwd_ssh = plain_ssh.clone();
        fwd_ssh.forward_agent = true;
        assert!(pool_key_for(&plain_ssh).is_some());
        assert!(pool_key_for(&fwd_ssh).is_none());
    }

    #[test]
    fn sanitizes_auth_banners_and_detects_otp_prompts() {
        let evil = "PRODUCTION\n\x1b]52;c;AAAA\x07\u{202E}Alert\nLine 3";
        let clean = sanitize_auth_banner(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("PRODUCTION\r\n"));
        assert!(clean.contains("Line 3\r\n"));

        assert!(looks_like_otp_prompt("Verification code: "));
        assert!(looks_like_otp_prompt("Enter 2FA OTP token:"));
        assert!(!looks_like_otp_prompt("Password: "));

        assert_eq!(format_ssh_signal(&Sig::KILL), "KILL");
        assert_eq!(
            format_ssh_signal(&Sig::Custom("USR2\x1b[31m".to_string())),
            "USR2[31m"
        );
    }

    #[test]
    fn classifies_retryable_vs_fatal_ssh_errors_and_strips_ansi_logs() {
        assert!(is_non_retryable_ssh_error("Authentication failed: all methods rejected"));
        assert!(is_non_retryable_ssh_error("Host key verification failed for example.com"));
        assert!(is_non_retryable_ssh_error("Authentication cancelled by user"));
        assert!(!is_non_retryable_ssh_error("Connection failed: Connection refused (os error 61)"));
        assert!(!is_non_retryable_ssh_error("Connection failed: Connection reset by peer"));
        assert!(!is_non_retryable_ssh_error("Connection timed out after 15 seconds."));
        assert!(!is_non_retryable_ssh_error("DNS resolution failed for prod.internal"));

        assert_eq!(
            strip_ansi_for_log("\x1b[36m[Fjord]\x1b[0m Connecting to \x1b[1mroot@10.0.0.23\x1b[0m...\r\n"),
            "[Fjord] Connecting to root@10.0.0.23..."
        );
    }

    #[test]
    fn classifies_clean_exit_vs_signal_vs_unexpected_drop() {
        let clean = classify_ssh_session_exit(false, Some(0), None, false, false, Vec::new());
        assert_eq!(clean.kind, SessionExitKind::Clean);
        assert_eq!(clean.code, Some(0));

        let nonzero = classify_ssh_session_exit(false, Some(130), None, false, false, Vec::new());
        assert_eq!(nonzero.kind, SessionExitKind::Clean);
        assert_eq!(nonzero.code, Some(130));

        let signaled = classify_ssh_session_exit(
            false,
            None,
            Some("TERM".to_string()),
            false,
            false,
            Vec::new(),
        );
        assert_eq!(signaled.kind, SessionExitKind::Disconnected);
        assert_eq!(signaled.signal.as_deref(), Some("TERM"));

        let timed_out = classify_ssh_session_exit(false, Some(0), None, true, false, Vec::new());
        assert_eq!(timed_out.kind, SessionExitKind::Disconnected);
        assert!(
            timed_out
                .error_summary
                .as_deref()
                .is_some_and(|s| s.contains("timed out"))
        );

        let abrupt = classify_ssh_session_exit(false, None, None, false, false, Vec::new());
        assert_eq!(abrupt.kind, SessionExitKind::Disconnected);

        let user_closed = classify_ssh_session_exit(true, None, None, false, true, Vec::new());
        assert_eq!(user_closed.kind, SessionExitKind::ClosedByUser);
    }

    #[test]
    fn build_client_config_leaves_inactivity_timeout_unset() {
        let disabled_ka = build_client_config(0, false, &[]);
        assert_eq!(disabled_ka.inactivity_timeout, None);
        assert_eq!(disabled_ka.keepalive_interval, None);

        let enabled_ka = build_client_config(30, false, &[]);
        assert_eq!(enabled_ka.inactivity_timeout, None);
        assert_eq!(enabled_ka.keepalive_interval, Some(Duration::from_secs(30)));
    }

    #[test]
    fn agent_relay_forwards_allowed_opcodes_and_rejects_mutating_opcodes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        runtime().block_on(async {
            let (mut remote_client, remote_server) = tokio::io::duplex(4096);
            let (local_client, mut local_agent) = tokio::io::duplex(4096);

            let relay_task = tokio::spawn(relay_filtered_agent_channel(
                remote_server,
                local_client,
                None,
            ));
            let agent_task = tokio::spawn(async move {
                // Expect only the allowed SSH_AGENTC_REQUEST_IDENTITIES (11) message.
                let mut hdr = [0u8; 4];
                local_agent.read_exact(&mut hdr).await.unwrap();
                let len = u32::from_be_bytes(hdr) as usize;
                let mut body = vec![0u8; len];
                local_agent.read_exact(&mut body).await.unwrap();
                assert_eq!(body, vec![11u8]);
                // Reply with SSH_AGENT_IDENTITIES_ANSWER (12) containing 0 keys.
                let reply = [0u8, 0, 0, 5, 12, 0, 0, 0, 0];
                local_agent.write_all(&reply).await.unwrap();
                local_agent.flush().await.unwrap();
            });

            // 1. Send disallowed SSH_AGENTC_ADD_IDENTITY (17) -> must get SSH_AGENT_FAILURE (5)
            // without touching local_agent.
            remote_client
                .write_all(&[0, 0, 0, 1, 17])
                .await
                .unwrap();
            let mut fail_resp = [0u8; 5];
            remote_client.read_exact(&mut fail_resp).await.unwrap();
            assert_eq!(fail_resp, [0, 0, 0, 1, 5]);

            // 2. Send allowed SSH_AGENTC_REQUEST_IDENTITIES (11) -> forwarded to local_agent.
            remote_client
                .write_all(&[0, 0, 0, 1, 11])
                .await
                .unwrap();
            let mut ok_resp = [0u8; 9];
            remote_client.read_exact(&mut ok_resp).await.unwrap();
            assert_eq!(ok_resp, [0, 0, 0, 5, 12, 0, 0, 0, 0]);

            drop(remote_client);
            agent_task.await.unwrap();
            relay_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn validates_env_vars_and_separates_proxied_pool_keys() {
        let parsed = parse_ssh_env_vars("EDITOR=nvim, LC_ALL=en_US.UTF-8; EDITOR=vim").unwrap();
        assert_eq!(
            parsed,
            vec![
                ("EDITOR".to_string(), "vim".to_string()),
                ("LC_ALL".to_string(), "en_US.UTF-8".to_string()),
            ]
        );
        assert_eq!(format_ssh_env_vars(&parsed), "EDITOR=vim, LC_ALL=en_US.UTF-8");
        assert!(parse_ssh_env_vars("BAD-NAME=1").is_err());
        assert!(parse_ssh_env_vars("NO_EQUALS").is_err());
        assert!(validate_ssh_env_var("OK_1", "bad\nval").is_err());

        let direct = SshConfig::parse_target("alice@prod.example.com").unwrap();
        let mut via_socks = direct.clone();
        via_socks.proxy = Some(SshProxyConfig::parse("socks5://127.0.0.1:1080").unwrap());
        let mut via_auth_proxy = direct.clone();
        via_auth_proxy.proxy =
            Some(SshProxyConfig::parse("http://ops:secret@proxy.internal:8080").unwrap());

        assert!(pool_key_for(&direct).is_some());
        assert!(pool_key_for(&via_socks).is_some());
        assert_ne!(pool_key_for(&direct), pool_key_for(&via_socks));
        // Password-authenticated proxies are never pooled.
        assert!(pool_key_for(&via_auth_proxy).is_none());
    }

    #[test]
    fn validate_ssh_host_blocks_known_hosts_metacharacters() {
        assert!(validate_ssh_host("prod-01.example.com").is_ok());
        assert!(validate_ssh_host("10.0.0.1").is_ok());
        assert!(validate_ssh_host("2001:db8::1").is_ok());
        assert!(validate_ssh_host("fe80::1%en0").is_ok());
        for bad in [
            "*",
            "*,evil.com",
            "host?1",
            "!not-host",
            "#comment",
            "|1|hash",
            "a,b",
            "[host]:22",
            "host:22",
            "host;id",
            "host%00",
        ] {
            assert!(
                validate_ssh_host(bad).is_err(),
                "expected validate_ssh_host to reject `{bad}`"
            );
        }
    }

    #[test]
    fn agent_relay_enforces_pinned_key_on_identities_and_sign_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn encode_agent_packet(payload: &[u8]) -> Vec<u8> {
            let mut pkt = Vec::with_capacity(4 + payload.len());
            pkt.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            pkt.extend_from_slice(payload);
            pkt
        }

        fn push_wire_str(buf: &mut Vec<u8>, data: &[u8]) {
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(data);
        }

        let key_allowed = b"ssh-ed25519-allowed-key-blob";
        let key_other = b"ssh-ed25519-other-key-blob";
        let pinned_fp = sha256_wire_blob_fingerprint(key_allowed);

        runtime().block_on(async {
            let (mut remote_client, remote_server) = tokio::io::duplex(4096);
            let (local_client, mut local_agent) = tokio::io::duplex(4096);

            let pinned_clone = pinned_fp.clone();
            let relay_task = tokio::spawn(async move {
                relay_filtered_agent_channel(remote_server, local_client, Some(&pinned_clone)).await
            });

            let agent_task = tokio::spawn(async move {
                // 1. Expect REQUEST_IDENTITIES (11) -> return 2 keys (other + allowed).
                let mut hdr = [0u8; 4];
                local_agent.read_exact(&mut hdr).await.unwrap();
                let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
                local_agent.read_exact(&mut body).await.unwrap();
                assert_eq!(body, vec![11u8]);

                let mut id_reply = vec![12u8];
                id_reply.extend_from_slice(&2u32.to_be_bytes());
                push_wire_str(&mut id_reply, key_other);
                push_wire_str(&mut id_reply, b"other");
                push_wire_str(&mut id_reply, key_allowed);
                push_wire_str(&mut id_reply, b"allowed");
                local_agent
                    .write_all(&encode_agent_packet(&id_reply))
                    .await
                    .unwrap();
                local_agent.flush().await.unwrap();

                // 2. Expect only the allowed SIGN_REQUEST (13); the unpinned one must be blocked before reaching local_agent.
                local_agent.read_exact(&mut hdr).await.unwrap();
                let mut sign_body = vec![0u8; u32::from_be_bytes(hdr) as usize];
                local_agent.read_exact(&mut sign_body).await.unwrap();
                assert_eq!(sign_body[0], 13u8);
                let mut off = 1usize;
                assert_eq!(read_ssh_wire_string(&sign_body, &mut off), Some(key_allowed.as_slice()));

                // Return dummy SSH_AGENT_SIGN_RESPONSE (14).
                let mut sign_reply = vec![14u8];
                push_wire_str(&mut sign_reply, b"sig");
                local_agent
                    .write_all(&encode_agent_packet(&sign_reply))
                    .await
                    .unwrap();
                local_agent.flush().await.unwrap();
            });

            // 1. Request identities -> only 1 key (key_allowed) must be returned.
            remote_client.write_all(&encode_agent_packet(&[11u8])).await.unwrap();
            let mut hdr = [0u8; 4];
            remote_client.read_exact(&mut hdr).await.unwrap();
            let mut filtered = vec![0u8; u32::from_be_bytes(hdr) as usize];
            remote_client.read_exact(&mut filtered).await.unwrap();
            assert_eq!(filtered[0], 12u8);
            let count = u32::from_be_bytes([filtered[1], filtered[2], filtered[3], filtered[4]]);
            assert_eq!(count, 1);
            let mut off = 5usize;
            assert_eq!(read_ssh_wire_string(&filtered, &mut off), Some(key_allowed.as_slice()));

            // 2. SIGN_REQUEST for unpinned key -> blocked with SSH_AGENT_FAILURE (5).
            let mut bad_sign = vec![13u8];
            push_wire_str(&mut bad_sign, key_other);
            push_wire_str(&mut bad_sign, b"challenge");
            bad_sign.extend_from_slice(&0u32.to_be_bytes());
            remote_client.write_all(&encode_agent_packet(&bad_sign)).await.unwrap();
            let mut fail_resp = [0u8; 5];
            remote_client.read_exact(&mut fail_resp).await.unwrap();
            assert_eq!(fail_resp, [0, 0, 0, 1, 5]);

            // 3. SIGN_REQUEST for pinned key -> forwarded and signed.
            let mut ok_sign = vec![13u8];
            push_wire_str(&mut ok_sign, key_allowed);
            push_wire_str(&mut ok_sign, b"challenge");
            ok_sign.extend_from_slice(&0u32.to_be_bytes());
            remote_client.write_all(&encode_agent_packet(&ok_sign)).await.unwrap();
            remote_client.read_exact(&mut hdr).await.unwrap();
            let mut sig_resp = vec![0u8; u32::from_be_bytes(hdr) as usize];
            remote_client.read_exact(&mut sig_resp).await.unwrap();
            assert_eq!(sig_resp[0], 14u8);

            drop(remote_client);
            agent_task.await.unwrap();
            relay_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn validates_startup_command_and_bounds_ssh_event_log() {
        let mut cfg = SshConfig::parse_target("alice@prod.example.com").unwrap();
        cfg.startup_command = Some("tmux attach -d || tmux new".to_string());
        cfg.tunnel_only = true;
        assert!(cfg.validate().is_ok());

        let stripped = cfg.without_password();
        assert_eq!(
            stripped.startup_command.as_deref(),
            Some("tmux attach -d || tmux new")
        );
        assert!(stripped.tunnel_only);

        cfg.startup_command = Some("bad\0cmd".to_string());
        assert!(cfg.validate().is_err());

        cfg.startup_command = Some("a".repeat(4097));
        assert!(cfg.validate().is_err());

        let log = Arc::new(Mutex::new(Vec::new()));
        for i in 0..(MAX_SSH_EVENT_LOG_ENTRIES + 20) {
            record_ssh_event(&log, format!("event-{i}\x1b[31m\u{202E}"));
        }
        let entries = log.lock();
        assert_eq!(entries.len(), MAX_SSH_EVENT_LOG_ENTRIES);
        assert!(entries.last().unwrap().contains("event-275"));
        assert!(!entries.last().unwrap().contains('\x1b'));
        assert!(!entries.last().unwrap().contains('\u{202E}'));
    }

    #[test]
    fn rewrites_sudo_commands_for_single_invocation_and_noninteractive_modes() {
        assert_eq!(
            prepare_sudo_stdin_command("sudo systemctl restart smbd"),
            "sudo -k -S -p '' -- systemctl restart smbd"
        );
        assert_eq!(
            prepare_sudo_stdin_command("sudo -- /bin/sh -c 'true'"),
            "sudo -k -S -p '' -- /bin/sh -c 'true'"
        );
        assert_eq!(
            prepare_sudo_noninteractive_command("sudo systemctl restart smbd"),
            "sudo -n -- systemctl restart smbd"
        );
        assert_eq!(
            prepare_sudo_noninteractive_command("sudo -- /bin/sh -c 'true'"),
            "sudo -n -- /bin/sh -c 'true'"
        );
        assert_eq!(prepare_sudo_stdin_command("ls -la"), "ls -la");
    }
}
