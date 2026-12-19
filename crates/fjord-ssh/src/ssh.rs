//! Native Rust SSH client session powered by `russh`.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use russh::client::{self, Handle, Handler};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::agent::AgentIdentity;
use russh::keys::known_hosts;
use russh::{ChannelMsg, Disconnect};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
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

/// Host key verification policy for SSH connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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
}

impl SshConfig {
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
        if host.is_empty() {
            return Err("Missing hostname".to_string());
        }

        Ok(Self {
            host,
            port,
            username,
            auth: SshAuth::Agent,
            host_key_policy: HostKeyPolicy::TrustOnFirstUse,
            term: "xterm-256color".to_string(),
            size: SessionSize::default(),
        })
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
        return Ok((addr.to_string(), port));
    }

    // If there is exactly one colon, treat the suffix as port; multiple colons indicate raw IPv6.
    if input.matches(':').count() == 1
        && let Some((host, port_str)) = input.rsplit_once(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port: {port_str}"))?;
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

        let fingerprint = pubkey.fingerprint(russh::keys::HashAlg::Sha256);
        let alg = pubkey.algorithm();

        match known_hosts::check_known_hosts(&self.host, self.port, &pubkey) {
            Ok(true) => {
                debug!(host = %self.host, port = self.port, "host key verified in known_hosts");
                Ok(true)
            }
            Ok(false) => match self.policy {
                HostKeyPolicy::TrustOnFirstUse => {
                    if let Err(err) = known_hosts::learn_known_hosts(&self.host, self.port, &pubkey)
                    {
                        warn!("failed to save host key to known_hosts: {err}");
                    } else {
                        let _ = self.status_tx.send(format!(
                            "\x1b[2mTrusted new host key ({alg} {fingerprint}) and added to ~/.ssh/known_hosts.\x1b[0m\r\n"
                        ));
                    }
                    Ok(true)
                }
                HostKeyPolicy::Strict => {
                    let _ = self.status_tx.send(format!(
                        "\x1b[31mHost key verification failed: {} is not in ~/.ssh/known_hosts ({alg} {fingerprint}).\x1b[0m\r\n",
                        self.host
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
                if let Err(err) = known_hosts::learn_known_hosts(&self.host, self.port, &pubkey) {
                    warn!("failed to create known_hosts entry: {err}");
                } else {
                    let _ = self.status_tx.send(format!(
                        "\x1b[2mTrusted new host key ({alg} {fingerprint}) and added to ~/.ssh/known_hosts.\x1b[0m\r\n"
                    ));
                }
                Ok(true)
            }
            Err(err) => {
                // Fail closed on unexpected known_hosts parse/permission errors.
                warn!("known_hosts check error (failing closed): {err}");
                let _ = self.status_tx.send(format!(
                    "\x1b[31mHost key verification failed due to known_hosts error: {err}\x1b[0m\r\n"
                ));
                Ok(false)
            }
        }
    }
}

async fn run_ssh_session<F>(
    config: SshConfig,
    mut cmd_rx: mpsc::UnboundedReceiver<SshCommand>,
    on_output: &mut F,
    closed: &AtomicBool,
) -> SessionExit
where
    F: FnMut(&[u8]),
{
    let target = config.display_target();
    emit_line(
        on_output,
        &format!("\x1b[36m[Fjord]\x1b[0m Connecting to \x1b[1m{target}\x1b[0m...\r\n"),
    );

    let (status_tx, mut status_rx) = mpsc::unbounded_channel::<String>();

    let mut client_cfg = client::Config {
        inactivity_timeout: Some(Duration::from_secs(60 * 60)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    };
    client_cfg.window_size = 2 * 1024 * 1024;

    let handler = FjordClientHandler {
        host: config.host.clone(),
        port: config.port,
        policy: config.host_key_policy,
        status_tx,
    };

    let connect_addr = (config.host.as_str(), config.port);
    let connect_result = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(Arc::new(client_cfg), connect_addr, handler),
    )
    .await;

    while let Ok(msg) = status_rx.try_recv() {
        emit_line(on_output, &msg);
    }

    let mut session = match connect_result {
        Ok(Ok(handle)) => handle,
        Ok(Err(err)) => {
            emit_line(
                on_output,
                &format!("\x1b[31mConnection failed:\x1b[0m {err}\r\n"),
            );
            return SessionExit { code: Some(255) };
        }
        Err(_) => {
            emit_line(
                on_output,
                "\x1b[31mConnection timed out after 15 seconds.\x1b[0m\r\n",
            );
            return SessionExit { code: Some(255) };
        }
    };

    // Authenticate (1Password / SSH agent first, optional password fallback).
    if let Err(err) = authenticate(&mut session, &config, on_output).await {
        emit_line(
            on_output,
            &format!("\x1b[31mAuthentication failed:\x1b[0m {err}\r\n"),
        );
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        return SessionExit { code: Some(255) };
    }

    info!(%target, "SSH authenticated; opening interactive shell channel");

    let mut channel = match session.channel_open_session().await {
        Ok(ch) => ch,
        Err(err) => {
            emit_line(
                on_output,
                &format!("\x1b[31mFailed to open SSH session channel:\x1b[0m {err}\r\n"),
            );
            return SessionExit { code: Some(255) };
        }
    };

    // Use the latest queued resize if the UI resized while connecting.
    let mut initial_size = config.size;
    let mut pending_writes: Vec<Vec<u8>> = Vec::new();
    while let Ok(cmd) = cmd_rx.try_recv() {
        match cmd {
            SshCommand::Resize(sz) => initial_size = sz,
            SshCommand::Write(bytes) => pending_writes.push(bytes),
            SshCommand::Close => {
                let _ = channel.close().await;
                let _ = session
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                return SessionExit { code: Some(0) };
            }
        }
    }

    if let Err(err) = channel
        .request_pty(
            true,
            &config.term,
            initial_size.cols.max(2) as u32,
            initial_size.rows.max(1) as u32,
            initial_size.pixel_width as u32,
            initial_size.pixel_height as u32,
            &[],
        )
        .await
    {
        emit_line(
            on_output,
            &format!("\x1b[31mFailed to allocate remote PTY:\x1b[0m {err}\r\n"),
        );
        return SessionExit { code: Some(255) };
    }

    if let Err(err) = channel.request_shell(true).await {
        emit_line(
            on_output,
            &format!("\x1b[31mFailed to start remote shell:\x1b[0m {err}\r\n"),
        );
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
                    Some(SshCommand::Write(bytes)) => {
                        if channel.data(bytes.as_slice()).await.is_err() {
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

    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    SessionExit { code: exit_code }
}

/// Connect and authenticate a standalone `russh` session (used by SFTP and port forwarding).
pub(crate) async fn connect_and_authenticate(
    config: &SshConfig,
) -> Result<Handle<FjordClientHandler>, String> {
    let (status_tx, _status_rx) = mpsc::unbounded_channel::<String>();
    let mut client_cfg = client::Config {
        inactivity_timeout: Some(Duration::from_secs(60 * 60)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    };
    client_cfg.window_size = 2 * 1024 * 1024;

    let handler = FjordClientHandler {
        host: config.host.clone(),
        port: config.port,
        policy: config.host_key_policy,
        status_tx,
    };

    let mut session = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(Arc::new(client_cfg), (config.host.as_str(), config.port), handler),
    )
    .await
    .map_err(|_| "SSH connection timed out".to_string())?
    .map_err(|err| format!("SSH connection failed: {err}"))?;

    let mut sink = |_bytes: &[u8]| {};
    authenticate(&mut session, config, &mut sink).await?;
    Ok(session)
}

async fn authenticate<F>(
    session: &mut Handle<FjordClientHandler>,
    config: &SshConfig,
    on_output: &mut F,
) -> Result<(), String>
where
    F: FnMut(&[u8]),
{
    let try_agent = matches!(config.auth, SshAuth::Agent | SshAuth::AgentOrPassword(_));
    let password = match &config.auth {
        SshAuth::Password(p) | SshAuth::AgentOrPassword(p) if !p.is_empty() => Some(p.as_str()),
        _ => None,
    };

    let mut agent_notes: Vec<String> = Vec::new();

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

                let identities = match agent.request_identities().await {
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

                for identity in identities {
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
                        Ok(auth_res) if auth_res.success() => return Ok(()),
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
            Ok(res) if res.success() => return Ok(()),
            Ok(_) => {
                // Some servers (e.g. PAM-backed OpenSSH) require keyboard-interactive instead of password.
                if try_keyboard_interactive(session, &config.username, pwd).await {
                    return Ok(());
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
                let answers = prompts.iter().map(|_| password.to_string()).collect();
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
    }
}
