//! Native Rust SFTP v3 client over `russh` channels.
//!
//! Uses Fjord's existing `russh` + 1Password SSH agent authentication with zero external SFTP crates.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex as SyncMutex;
use russh::client::Handle;
use russh::Disconnect;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, BufStream, BufWriter};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::ssh::{
    AcquiredSession, FjordClientHandler, SshAuth, SshConfig, auth_cache_epoch, is_bidi_override,
    open_sftp_session_channel, runtime, sanitize_terminal_text,
};

// SFTP v3 packet types (draft-ietf-secsh-filexfer-02).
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
const SSH_FX_PERMISSION_DENIED: u32 = 3;

const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;
const SSH_FXF_EXCL: u32 = 0x0000_0020;

const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

const MAX_SFTP_PACKET: usize = 4 * 1024 * 1024;
const CHUNK_SIZE: usize = 32 * 1024;
/// OpenSSH `sftp-server` accepts `SSH_FXP_WRITE` payloads up to 256 KiB (`SFTP_MAX_MSG_LENGTH`);
/// 64 KiB chunks halve `SSH_FXP_WRITE`/`pwrite()`/`SSH_FXP_STATUS` overhead while staying well
/// within server limits.
const OPENSSH_WRITE_CHUNK_SIZE: usize = 64 * 1024;
/// Read/write buffer around `russh::ChannelStream` so SFTP frames pack continuously into full
/// 32 KiB SSH channel packets (eliminating 29-byte runt SSH frames on 32 KiB writes) and
/// coalesced `SSH_FXP_READ` requests / `SSH_FXP_STATUS` ACKs batch into single SSH packets.
const SFTP_STREAM_BUF_BYTES: usize = 128 * 1024;
const SFTP_PIPELINE_DEPTH: usize = 32;
const SFTP_UPLOAD_ACK_BATCH: usize = 4;
const SFTP_READ_REFILL_BATCH: usize = 8;
/// Maximum size of a file eligible for pipelined multi-file small-transfer batching.
pub const SMALL_FILE_BATCH_MAX_BYTES: u64 = CHUNK_SIZE as u64;
/// Maximum number of small files pipelined together on a single SFTP channel per round.
pub const SMALL_FILE_BATCH_MAX_ITEMS: usize = 16;
const MAX_PENDING_SFTP_REPLIES: usize = SFTP_PIPELINE_DEPTH * 2 + 8;
const LOCAL_IO_BUF_BYTES: usize = 256 * 1024;
const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ATTR_EXTENSIONS: u32 = 256;
const MAX_RECURSIVE_DEPTH: usize = 32;
const MAX_RECURSIVE_ENTRIES: usize = 10_000;
const MAX_STREAMING_TREE_ENTRIES: usize = 100_000;
const MAX_SYMLINK_STATS_PER_DIR: usize = 128;
const MAX_TRANSFER_RETRIES: u8 = 3;
const RETRY_BACKOFF_MS: [u64; 3] = [500, 1_500, 3_000];
const SFTP_UNAVAILABLE_PREFIX: &str = "SFTP subsystem unavailable:";

fn is_sftp_subsystem_unavailable(err: &str) -> bool {
    err.starts_with(SFTP_UNAVAILABLE_PREFIX)
}

static ATOMIC_PART_SEQ: AtomicU64 = AtomicU64::new(1);

/// Remote file/directory metadata returned by `SSH_FXP_STAT` / `SSH_FXP_LSTAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SftpStat {
    pub size: u64,
    pub permissions: u32,
    pub mtime: Option<u64>,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// How to handle an existing destination file during an upload or download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferConflictPolicy {
    Overwrite,
    OverwriteIfNewer,
    OverwriteIfDifferentSizeOrNewer,
    Resume,
    Rename,
    Skip,
}

/// Decide whether an existing destination file should be skipped under `policy`.
pub fn should_skip_by_policy(
    policy: TransferConflictPolicy,
    source_size: Option<u64>,
    source_mtime: Option<u64>,
    dest_size: u64,
    dest_mtime: Option<u64>,
) -> bool {
    let source_is_newer = match (source_mtime, dest_mtime) {
        (Some(s), Some(d)) => s > d,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => false,
    };
    match policy {
        TransferConflictPolicy::Skip => true,
        TransferConflictPolicy::OverwriteIfNewer => !source_is_newer,
        TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {
            let same_size = source_size == Some(dest_size);
            same_size && !source_is_newer
        }
        TransferConflictPolicy::Overwrite
        | TransferConflictPolicy::Resume
        | TransferConflictPolicy::Rename => false,
    }
}

/// Live streaming transfer progress snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub transferred: u64,
    pub total: Option<u64>,
    /// Bytes transferred during this transfer operation (excluding resumed prefix).
    pub session_transferred: u64,
    /// Active byte-transfer elapsed milliseconds (excludes connection, auth prompts, conflicts, and retry backoff).
    pub elapsed_ms: u64,
}

/// Descriptor for a single small file (`<= SMALL_FILE_BATCH_MAX_BYTES`) in a pipelined
/// multi-file SFTP download batch.
#[derive(Debug, Clone)]
pub struct SmallDownloadRequest {
    pub remote_path: String,
    pub dest_path: PathBuf,
    pub known_size: u64,
    pub known_mtime: Option<u64>,
    pub policy: TransferConflictPolicy,
}

/// Descriptor for a single small local file (`<= SMALL_FILE_BATCH_MAX_BYTES`) in a pipelined
/// multi-file SFTP upload batch.
#[derive(Debug, Clone)]
pub struct SmallUploadRequest {
    pub local_path: PathBuf,
    pub remote_path: String,
    pub policy: TransferConflictPolicy,
}

/// Outcome of a completed streaming file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOutcome {
    pub bytes_transferred: u64,
    pub dest_path: String,
    pub skipped: bool,
    pub resumed_from: u64,
    pub retries: u8,
    pub skip_reason: Option<String>,
    /// Active byte-transfer elapsed milliseconds (excludes connection, auth prompts, conflicts, and retry backoff).
    pub elapsed_ms: u64,
}

/// A remote file discovered during recursive directory traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTreeEntry {
    pub remote_path: String,
    /// Relative path segments under the traversed root (guaranteed safe single-segment names).
    pub rel_components: Vec<String>,
    pub size: u64,
    pub mtime: Option<u64>,
    pub is_dir: bool,
}

/// Format a byte count into a concise human-readable string (`0 B`, `14.2 KB`, `1.8 GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Format a POSIX mode bitmask as symbolic rwx string (e.g. `rwxr-xr-x`) + octal (`0755`).
pub fn format_unix_mode(permissions: u32) -> String {
    let mode = permissions & 0o777;
    if mode == 0 {
        return "—".to_string();
    }
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    let mut sym = String::with_capacity(9);
    for (mask, ch) in bits {
        sym.push(if mode & mask != 0 { ch } else { '-' });
    }
    sym
}

/// Format a Unix epoch timestamp (UTC) as `YYYY-MM-DD HH:MM`.
pub fn format_unix_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}")
}

/// Join a POSIX remote base directory and entry name without duplicating slashes.
pub fn join_remote_path(base: &str, name: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.is_empty() || base == "." {
        if base.is_empty() {
            format!("/{name}")
        } else {
            name.to_string()
        }
    } else {
        format!("{base}/{name}")
    }
}

/// Compute the parent directory of a POSIX remote path (clamped at `/`).
pub fn parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => trimmed[..idx].to_string(),
        None => ".".to_string(),
    }
}

/// A single directory entry returned by SFTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    pub mtime: Option<u64>,
}

impl SftpEntry {
    /// Sanitized display name with control characters and Bidi overrides stripped.
    pub fn display_name(&self) -> String {
        sanitize_terminal_text(&self.name)
    }

    pub fn formatted_size(&self) -> String {
        if self.is_dir {
            return "—".to_string();
        }
        format_bytes(self.size)
    }

    pub fn formatted_permissions(&self) -> String {
        format_unix_mode(self.permissions)
    }

    pub fn formatted_mtime(&self) -> String {
        self.mtime
            .map(format_unix_timestamp)
            .unwrap_or_else(|| "—".to_string())
    }
}

/// Directory listing result including the server-resolved canonical path.
#[derive(Debug, Clone)]
pub struct SftpListing {
    pub path: String,
    pub entries: Vec<SftpEntry>,
}

/// Persistent, reusable SFTP session multiplexed over Fjord's per-host SSH connection pool.
///
/// Keeping one `SftpSession` alive for the lifetime of an SFTP browser eliminates repeated
/// TCP/SSH handshakes, agent prompts, and SFTP subsystem negotiations on every folder click
/// or file operation, with transparent reconnect if the remote server closes an idle channel.
#[derive(Clone)]
pub struct SftpSession {
    inner: Arc<SftpSessionInner>,
}

/// Shared SSH transport and RAM-only session password scoped to one SFTP browser tab and
/// all of its background transfer queue workers.
///
/// Multiplexing SFTP worker channels over the browser's already-authenticated SSH transport
/// avoids re-prompting for passwords or 2FA when starting downloads/uploads. If a server hits
/// `MaxSessions` or drops mid-transfer, the zeroized RAM-only session password lets worker
/// connections authenticate without nagging the user — and is wiped on tab close or vault lock.
/// Epoch-scoped RAM cache for passwords across an SFTP session's target and jump-host hops
/// (including any authenticated outbound HTTP/SOCKS5 proxy passwords), automatically zeroized
/// on drop or when `AUTH_CACHE_EPOCH` advances (vault lock).
#[derive(Clone, Default)]
struct CachedHopSecret {
    auth_password: Option<(Zeroizing<String>, bool)>,
    proxy_password: Option<Zeroizing<String>>,
}

fn extract_hop_secrets(config: &SshConfig) -> Vec<CachedHopSecret> {
    let mut out = Vec::new();
    let mut cursor = Some(config);
    while let Some(hop) = cursor {
        let auth_password = match &hop.auth {
            SshAuth::Agent => None,
            SshAuth::AgentOrPassword(pwd) if !pwd.is_empty() => Some((pwd.clone(), false)),
            SshAuth::Password(pwd) if !pwd.is_empty() => Some((pwd.clone(), true)),
            _ => None,
        };
        let proxy_password = hop
            .proxy
            .as_ref()
            .and_then(|p| p.password.as_ref())
            .filter(|p| !p.is_empty())
            .cloned();
        out.push(CachedHopSecret {
            auth_password,
            proxy_password,
        });
        cursor = hop.jump_host.as_deref();
    }
    out
}

fn apply_hop_secrets(config: &mut SshConfig, secrets: &[CachedHopSecret]) {
    let mut cursor = Some(config);
    let mut idx = 0usize;
    while let Some(hop) = cursor {
        if let Some(sec) = secrets.get(idx) {
            if matches!(hop.auth, SshAuth::Agent)
                && let Some((ref pwd, password_only)) = sec.auth_password
            {
                hop.auth = if password_only {
                    SshAuth::Password(pwd.clone())
                } else {
                    SshAuth::AgentOrPassword(pwd.clone())
                };
            }
            if let Some(ref mut proxy) = hop.proxy
                && proxy.password.is_none()
                && let Some(ref ppwd) = sec.proxy_password
            {
                proxy.password = Some(ppwd.clone());
            }
        }
        idx += 1;
        cursor = hop.jump_host.as_deref_mut();
    }
}

struct SftpSharedTransport {
    handle: AsyncMutex<Option<(u64, Arc<Handle<FjordClientHandler>>)>>,
    hop_secrets: SyncMutex<Option<(u64, Vec<CachedHopSecret>)>>,
    sftp_unavailable: AtomicBool,
    allow_scp_fallback: AtomicBool,
}

impl SftpSharedTransport {
    fn new(initial_secrets: Vec<CachedHopSecret>) -> Self {
        let has_any = initial_secrets
            .iter()
            .any(|s| s.auth_password.is_some() || s.proxy_password.is_some());
        let hop_secrets = has_any.then(|| (auth_cache_epoch(), initial_secrets));
        Self {
            handle: AsyncMutex::new(None),
            hop_secrets: SyncMutex::new(hop_secrets),
            sftp_unavailable: AtomicBool::new(false),
            allow_scp_fallback: AtomicBool::new(true),
        }
    }

    fn purge_session_password(&self) {
        self.hop_secrets.lock().take();
    }

    async fn live_handle(&self) -> Option<Arc<Handle<FjordClientHandler>>> {
        let epoch = auth_cache_epoch();
        let mut guard = self.handle.lock().await;
        match guard.as_ref() {
            Some((saved_epoch, h)) if *saved_epoch == epoch && !h.is_closed() => {
                Some(Arc::clone(h))
            }
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    async fn store_handle_if_needed(&self, handle: Arc<Handle<FjordClientHandler>>) {
        let epoch = auth_cache_epoch();
        let mut guard = self.handle.lock().await;
        let replace = match guard.as_ref() {
            Some((saved_epoch, existing)) => *saved_epoch != epoch || existing.is_closed(),
            None => true,
        };
        if replace {
            *guard = Some((epoch, handle));
        }
    }

    async fn invalidate_handle(&self, broken: &Arc<Handle<FjordClientHandler>>) {
        let mut guard = self.handle.lock().await;
        if guard
            .as_ref()
            .is_some_and(|(_, existing)| Arc::ptr_eq(existing, broken) || existing.is_closed())
        {
            *guard = None;
        }
    }

    fn effective_config(&self, base: &SshConfig) -> SshConfig {
        let epoch = auth_cache_epoch();
        let mut guard = self.hop_secrets.lock();
        let cached = match guard.as_ref() {
            Some((saved_epoch, secrets)) if *saved_epoch == epoch => Some(secrets.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        };
        drop(guard);
        let mut cfg = base.clone();
        if let Some(secrets) = cached {
            apply_hop_secrets(&mut cfg, &secrets);
        }
        cfg
    }

    fn store_session_password(&self, password: Zeroizing<String>) {
        if password.is_empty() {
            return;
        }
        let epoch = auth_cache_epoch();
        let mut guard = self.hop_secrets.lock();
        match guard.as_mut() {
            Some((saved_epoch, secrets)) if *saved_epoch == epoch => {
                if let Some(first) = secrets.first_mut() {
                    first.auth_password = Some((password, false));
                } else {
                    secrets.push(CachedHopSecret {
                        auth_password: Some((password, false)),
                        proxy_password: None,
                    });
                }
            }
            _ => {
                *guard = Some((
                    epoch,
                    vec![CachedHopSecret {
                        auth_password: Some((password, false)),
                        proxy_password: None,
                    }],
                ));
            }
        }
    }
}

impl Drop for SftpSharedTransport {
    fn drop(&mut self) {
        self.hop_secrets.get_mut().take();
        if let Some((_, handle)) = self.handle.get_mut().take() {
            runtime().spawn(async move {
                if Arc::strong_count(&handle) == 1 && !handle.is_closed() {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "", "en")
                        .await;
                }
            });
        }
    }
}

struct SftpSessionInner {
    config: SshConfig,
    shared: Arc<SftpSharedTransport>,
    client: AsyncMutex<Option<SftpClient>>,
}

impl Drop for SftpSessionInner {
    fn drop(&mut self) {
        // `russh::ChannelStream` calls `tokio::spawn` inside its `Drop` impl, so dropping
        // `SftpClient` on a non-Tokio UI thread panics with "no reactor running". Always move
        // any live client onto the shared Tokio runtime for clean async teardown.
        if let Some(client) = self.client.get_mut().take() {
            runtime().spawn(async move {
                drop(client);
            });
        }
    }
}

impl SftpSession {
    pub fn new(config: SshConfig) -> Self {
        // Move any vault/initial passwords (across the target hop, jump-host chain, and
        // authenticated proxies) into the epoch-scoped RAM cache and strip them from the
        // long-lived `SshConfig` so locking the vault immediately invalidates and zeroizes them.
        let initial_secrets = extract_hop_secrets(&config);
        let sanitized_config = config.without_password();
        Self {
            inner: Arc::new(SftpSessionInner {
                config: sanitized_config,
                shared: Arc::new(SftpSharedTransport::new(initial_secrets)),
                client: AsyncMutex::new(None),
            }),
        }
    }

    /// Immediately zeroize any RAM-cached session password for this SFTP tab, drop any live
    /// SFTP channel, and disconnect its shared SSH transport handle (called when locking the vault).
    pub fn purge_cached_credentials(&self) {
        self.inner.shared.purge_session_password();
        let inner = Arc::clone(&self.inner);
        runtime().spawn(async move {
            let mut transport_to_disconnect = inner
                .shared
                .handle
                .lock()
                .await
                .take()
                .map(|(_, h)| h);
            if let Some(old_client) = inner.client.lock().await.take() {
                old_client.acquired.mark_broken();
                if transport_to_disconnect.is_none() {
                    transport_to_disconnect = Some(Arc::clone(&old_client.acquired.handle));
                }
                drop(old_client);
            }
            if let Some(handle) = transport_to_disconnect
                && !handle.is_closed()
            {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                )
                .await;
            }
        });
    }

    /// Create an independent `SftpSession` sharing the same SSH configuration and tab-scoped
    /// authenticated transport (for background transfer queue workers so bulk transfers never
    /// block interactive directory browsing and never re-prompt for credentials).
    pub fn clone_for_worker(&self) -> Self {
        Self {
            inner: Arc::new(SftpSessionInner {
                config: self.inner.config.clone(),
                shared: Arc::clone(&self.inner.shared),
                client: AsyncMutex::new(None),
            }),
        }
    }

    /// Drop the cached SFTP client and evict its underlying SSH handle from both the shared
    /// tab transport and the global SSH pool so subsequent operations open a fresh transport.
    async fn drop_broken_client(&self, slot: &mut Option<SftpClient>) {
        if let Some(old) = slot.take() {
            old.acquired.mark_broken();
            self.inner
                .shared
                .invalidate_handle(&old.acquired.handle)
                .await;
        }
    }

    /// Explicitly drop the cached SFTP channel so the next operation establishes a fresh one.
    pub fn reset_connection_blocking(&self) {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            this.drop_broken_client(&mut slot).await;
        });
    }

    /// Control whether this SFTP session automatically falls back to SCP when the remote server
    /// rejects or lacks the `sftp` subsystem.
    pub fn set_scp_fallback(&self, enabled: bool) {
        self.inner
            .shared
            .allow_scp_fallback
            .store(enabled, Ordering::Release);
    }

    async fn ensure_client<'a>(
        &self,
        slot: &'a mut Option<SftpClient>,
    ) -> Result<&'a mut SftpClient, String> {
        if self.inner.shared.sftp_unavailable.load(Ordering::Acquire) {
            return Err(format!("{SFTP_UNAVAILABLE_PREFIX} cached subsystem refusal"));
        }
        if slot.as_ref().is_some_and(|c| c.is_closed()) {
            self.drop_broken_client(slot).await;
        }
        if slot.is_none() {
            let shared_handle = self.inner.shared.live_handle().await;
            let effective_cfg = self.inner.shared.effective_config(&self.inner.config);
            let (client, captured_password) = match open_sftp_with_shared(
                &effective_cfg,
                shared_handle.as_ref(),
                Some(&self.inner.shared),
            )
            .await
            {
                Ok(ok) => ok,
                Err(err) => {
                    if is_sftp_subsystem_unavailable(&err) {
                        self.inner
                            .shared
                            .sftp_unavailable
                            .store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            };
            self.inner
                .shared
                .store_handle_if_needed(Arc::clone(&client.acquired.handle))
                .await;
            if let Some(pwd) = captured_password {
                self.inner.shared.store_session_password(pwd);
            }
            *slot = Some(client);
        }
        Ok(slot.as_mut().expect("SFTP client initialized"))
    }

    pub fn list_directory_blocking(&self, remote_path: String) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let had_existing = slot.is_some();
            let client = match this.ensure_client(&mut slot).await {
                Ok(c) => c,
                Err(err)
                    if is_sftp_subsystem_unavailable(&err)
                        && this.inner.shared.allow_scp_fallback.load(Ordering::Acquire) =>
                {
                    let shared_handle = this.inner.shared.live_handle().await;
                    let effective_cfg = this.inner.shared.effective_config(&this.inner.config);
                    let (listing, captured_pwd) = crate::scp::scp_list_directory_async(
                        &effective_cfg,
                        shared_handle.as_ref(),
                        &remote_path,
                    )
                    .await?;
                    if let Some(pwd) = captured_pwd {
                        this.inner.shared.store_session_password(pwd);
                    }
                    return Ok(listing);
                }
                Err(err) => return Err(err),
            };
            match list_directory_with_client(client, &remote_path).await {
                Ok(listing) => Ok(listing),
                Err(err) if had_existing && is_transport_error(&err) => {
                    this.drop_broken_client(&mut slot).await;
                    let fresh = this.ensure_client(&mut slot).await?;
                    let res = list_directory_with_client(fresh, &remote_path).await;
                    if let Err(ref retry_err) = res
                        && is_transport_error(retry_err)
                    {
                        this.drop_broken_client(&mut slot).await;
                    }
                    res
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    Err(err)
                }
            }
        })
    }

    pub fn download_file_blocking(
        &self,
        remote_path: String,
        dest_dir: PathBuf,
    ) -> Result<PathBuf, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let res = download_file_with_client(client, &remote_path, &dest_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    pub fn upload_files_and_list_blocking(
        &self,
        files: Vec<(PathBuf, String)>,
        list_dir: String,
    ) -> Result<(usize, SftpListing), String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let mut uploaded = 0usize;
            for (local_path, remote_path) in files {
                if let Err(err) = upload_file_with_client(client, &local_path, &remote_path).await {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
                uploaded += 1;
            }
            let listing = match list_directory_with_client(client, &list_dir).await {
                Ok(l) => l,
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
            };
            Ok((uploaded, listing))
        })
    }

    pub fn mkdir_and_list_blocking(
        &self,
        target_dir: String,
        list_dir: String,
    ) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            if let Err(err) = client.mkdir(&target_dir).await {
                if is_transport_error(&err) {
                    this.drop_broken_client(&mut slot).await;
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Create a new empty remote file exclusively (`SSH_FXF_CREAT | SSH_FXF_EXCL` so existing
    /// files are never clobbered) and refresh `list_dir`.
    pub fn create_empty_file_and_list_blocking(
        &self,
        target_file: String,
        list_dir: String,
    ) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let flags = SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL;
            match client.open_file(&target_file, flags).await {
                Ok(handle) => {
                    let _ = client.close_handle(&handle).await;
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    pub fn rename_and_list_blocking(
        &self,
        old_path: String,
        new_path: String,
        list_dir: String,
    ) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            if let Err(err) = client.rename_no_overwrite(&old_path, &new_path).await {
                if is_transport_error(&err) {
                    this.drop_broken_client(&mut slot).await;
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    pub fn delete_and_list_blocking(
        &self,
        target: String,
        is_dir: bool,
        list_dir: String,
    ) -> Result<SftpListing, String> {
        let (_, listing) = self.delete_recursive_and_list_blocking(target, is_dir, false, list_dir)?;
        Ok(listing)
    }

    /// Delete one or more remote files, symlinks, or directories recursively and perform a single
    /// directory refresh at the end so partial failures still update the listing accurately.
    pub fn delete_entries_and_list_blocking(
        &self,
        items: Vec<(String, bool, bool)>,
        list_dir: String,
    ) -> Result<(usize, Vec<String>, SftpListing), String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let mut total_deleted = 0usize;
            let mut errors = Vec::new();
            for (target, is_dir, is_symlink) in items {
                let res = if is_dir && !is_symlink {
                    let mut count = 0usize;
                    delete_dir_recursive_with_client(client, &target, 0, &mut count)
                        .await
                        .map(|()| count)
                } else {
                    client.remove(&target).await.map(|()| 1usize)
                };
                match res {
                    Ok(n) => total_deleted += n,
                    Err(err) => {
                        if is_transport_error(&err) {
                            this.drop_broken_client(&mut slot).await;
                            return Err(err);
                        }
                        errors.push(format!("{target}: {err}"));
                    }
                }
            }
            let listing = match list_directory_with_client(client, &list_dir).await {
                Ok(l) => l,
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
            };
            Ok((total_deleted, errors, listing))
        })
    }

    /// Delete a remote file, symlink, or (possibly non-empty) directory recursively and refresh `list_dir`.
    /// Never follows symlinks during recursive deletion.
    pub fn delete_recursive_and_list_blocking(
        &self,
        target: String,
        is_dir: bool,
        is_symlink: bool,
        list_dir: String,
    ) -> Result<(usize, SftpListing), String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let deleted = if is_dir && !is_symlink {
                let mut count = 0usize;
                if let Err(err) = delete_dir_recursive_with_client(client, &target, 0, &mut count).await {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
                count
            } else {
                if let Err(err) = client.remove(&target).await {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
                1
            };
            let listing = match list_directory_with_client(client, &list_dir).await {
                Ok(l) => l,
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
            };
            Ok((deleted, listing))
        })
    }

    /// Inspect a remote path (`SSH_FXP_STAT`), returning `Ok(None)` when the path does not exist.
    pub fn stat_blocking(&self, remote_path: String) -> Result<Option<SftpStat>, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let had_existing = slot.is_some();
            let client = this.ensure_client(&mut slot).await?;
            match client.stat_optional(&remote_path).await {
                Ok(st) => Ok(st),
                Err(err) if had_existing && is_transport_error(&err) => {
                    this.drop_broken_client(&mut slot).await;
                    let fresh = this.ensure_client(&mut slot).await?;
                    let res = fresh.stat_optional(&remote_path).await;
                    if let Err(ref retry_err) = res
                        && is_transport_error(retry_err)
                    {
                        this.drop_broken_client(&mut slot).await;
                    }
                    res
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    Err(err)
                }
            }
        })
    }

    /// Change UNIX permissions (`SSH_FXP_SETSTAT`) on a remote entry and refresh `list_dir`.
    pub fn chmod_and_list_blocking(
        &self,
        remote_path: String,
        permissions: u32,
        list_dir: String,
    ) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            if let Err(err) = client.setstat_permissions(&remote_path, permissions & 0o7777).await {
                if is_transport_error(&err) {
                    this.drop_broken_client(&mut slot).await;
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Stream files & subdirectories inside a remote directory breadth-first (never following
    /// symlinks), invoking `on_dir_batch(remote_dir, entries)` after each directory is read so
    /// transfer workers can start downloading immediately instead of waiting for the full tree
    /// scan to complete. Stops promptly when `cancel` is set or `on_dir_batch` returns `false`.
    pub fn walk_remote_tree_streaming<F>(
        &self,
        remote_dir: String,
        cancel: Arc<AtomicBool>,
        mut on_dir_batch: F,
    ) -> Result<usize, String>
    where
        F: FnMut(&str, Vec<RemoteTreeEntry>) -> bool,
    {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let res = walk_remote_tree_streaming_with_client(
                client,
                &remote_dir,
                &cancel,
                &mut on_dir_batch,
            )
            .await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Recursively collect files & subdirectories inside a remote directory (never following
    /// symlinks) so whole folders can be enqueued for download safely.
    pub fn collect_remote_tree_blocking(
        &self,
        remote_dir: String,
    ) -> Result<Vec<RemoteTreeEntry>, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let mut out = Vec::new();
            let res = collect_remote_tree_with_client(client, &remote_dir, &[], 0, &mut out).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res?;
            Ok(out)
        })
    }

    /// Ensure a batch of remote directories exist (creating missing parent components as needed).
    /// Used when uploading folder trees so empty directories are preserved on the remote server.
    pub fn ensure_remote_dirs_blocking(&self, remote_dirs: Vec<String>) -> Result<usize, String> {
        if remote_dirs.is_empty() {
            return Ok(0);
        }
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let mut created = 0usize;
            for dir in remote_dirs {
                let normalized = dir.trim_end_matches('/');
                if normalized.is_empty() || normalized == "." || normalized == "/" {
                    continue;
                }
                if client.known_remote_dirs.contains(normalized) {
                    continue;
                }
                if let Err(err) = ensure_remote_parent_dirs(client, normalized).await {
                    if is_transport_error(&err) {
                        this.drop_broken_client(&mut slot).await;
                    }
                    return Err(err);
                }
                match client.stat_optional(normalized).await {
                    Ok(Some(st)) if st.is_dir => {
                        client.remember_remote_dir(normalized);
                    }
                    Ok(Some(_)) => {
                        return Err(format!(
                            "Remote path exists and is not a directory: {normalized}"
                        ));
                    }
                    Ok(None) => {
                        if let Err(err) = client.mkdir(normalized).await {
                            if is_transport_error(&err) {
                                this.drop_broken_client(&mut slot).await;
                                return Err(err);
                            }
                            // Ignore AlreadyExists races across concurrent workers.
                            match client.stat_optional(normalized).await {
                                Ok(Some(st)) if st.is_dir => {}
                                Ok(Some(_)) => {
                                    return Err(format!(
                                        "Remote path exists and is not a directory: {normalized}"
                                    ));
                                }
                                Ok(None) => return Err(err),
                                Err(stat_err) => {
                                    if is_transport_error(&stat_err) {
                                        this.drop_broken_client(&mut slot).await;
                                    }
                                    return Err(stat_err);
                                }
                            }
                        } else {
                            created += 1;
                        }
                        client.remember_remote_dir(normalized);
                    }
                    Err(err) => {
                        if is_transport_error(&err) {
                            this.drop_broken_client(&mut slot).await;
                        }
                        return Err(err);
                    }
                }
            }
            Ok(created)
        })
    }

    /// Download a remote file into `dest_dir` with live progress, cancellation, conflict policy,
    /// automatic retry + resume on transport drops, `mtime` preservation, and atomic `.fjord.part` staging.
    ///
    /// Pass `known_size` and `known_mtime` (from a directory listing or recursive tree walk) to
    /// avoid an extra `SSH_FXP_STAT` round-trip per file on non-resume downloads.
    #[allow(clippy::too_many_arguments)]
    pub fn download_file_streaming<F>(
        &self,
        remote_path: String,
        dest_dir: PathBuf,
        policy: TransferConflictPolicy,
        known_size: Option<u64>,
        known_mtime: Option<u64>,
        cancel: Arc<AtomicBool>,
        on_progress: F,
    ) -> Result<TransferOutcome, String>
    where
        F: FnMut(TransferProgress),
    {
        self.download_file_streaming_inner(
            remote_path,
            dest_dir,
            None,
            policy,
            known_size,
            known_mtime,
            cancel,
            on_progress,
        )
    }

    /// Download a remote regular file directly to an exact local file path (e.g. when macOS
    /// `NSFilePromiseProvider` resolves a uniqued filename like `report 2.xlsx`), preserving
    /// atomic `.fjord.part` staging, automatic retry + resume, symlink checks, and `mtime`.
    #[allow(clippy::too_many_arguments)]
    pub fn download_file_to_path_streaming<F>(
        &self,
        remote_path: String,
        dest_path: PathBuf,
        policy: TransferConflictPolicy,
        known_size: Option<u64>,
        known_mtime: Option<u64>,
        cancel: Arc<AtomicBool>,
        on_progress: F,
    ) -> Result<TransferOutcome, String>
    where
        F: FnMut(TransferProgress),
    {
        let dest_dir = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| format!("Invalid download destination path: {}", dest_path.display()))?
            .to_path_buf();
        let raw_name = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("Invalid download filename: {}", dest_path.display()))?;
        let dest_name = sanitize_download_name(raw_name)?;
        self.download_file_streaming_inner(
            remote_path,
            dest_dir,
            Some(dest_name),
            policy,
            known_size,
            known_mtime,
            cancel,
            on_progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn download_file_streaming_inner<F>(
        &self,
        remote_path: String,
        dest_dir: PathBuf,
        dest_name_override: Option<String>,
        policy: TransferConflictPolicy,
        known_size: Option<u64>,
        known_mtime: Option<u64>,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<TransferOutcome, String>
    where
        F: FnMut(TransferProgress),
    {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let mut staging = DownloadStaging::default();
            let mut attempt: u8 = 0;

            loop {
                if cancel.load(Ordering::Acquire) {
                    staging.cleanup_on_abort().await;
                    return Err("Transfer cancelled".to_string());
                }
                let client = match this.ensure_client(&mut slot).await {
                    Ok(c) => c,
                    Err(err)
                        if is_sftp_subsystem_unavailable(&err)
                            && this.inner.shared.allow_scp_fallback.load(Ordering::Acquire) =>
                    {
                        staging.cleanup_on_abort().await;
                        let shared_handle = this.inner.shared.live_handle().await;
                        let effective_cfg = this.inner.shared.effective_config(&this.inner.config);
                        let (mut outcome, captured_pwd) = crate::scp::scp_download_file_async(
                            &effective_cfg,
                            shared_handle.as_ref(),
                            &remote_path,
                            &dest_dir,
                            policy,
                            &cancel,
                            on_progress,
                        )
                        .await?;
                        if let Some(pwd) = captured_pwd {
                            this.inner.shared.store_session_password(pwd);
                        }
                        if !outcome.skipped
                            && let Some(override_name) = &dest_name_override
                        {
                            let actual_path = PathBuf::from(&outcome.dest_path);
                            let desired_path = dest_dir.join(override_name);
                            if actual_path != desired_path {
                                tokio::fs::rename(&actual_path, &desired_path)
                                    .await
                                    .map_err(|e| {
                                        format!(
                                            "Could not move {} to {}: {e}",
                                            actual_path.display(),
                                            desired_path.display()
                                        )
                                    })?;
                                outcome.dest_path = desired_path.display().to_string();
                            }
                        }
                        return Ok(outcome);
                    }
                    Err(err) => {
                        if attempt < MAX_TRANSFER_RETRIES
                            && !cancel.load(Ordering::Acquire)
                            && is_transport_error(&err)
                        {
                            attempt += 1;
                            if !wait_retry_backoff(attempt, &cancel).await {
                                staging.cleanup_on_abort().await;
                                return Err("Transfer cancelled".to_string());
                            }
                            continue;
                        }
                        staging.cleanup_on_abort().await;
                        return Err(err);
                    }
                };

                let res = download_file_streaming_with_client(
                    client,
                    &remote_path,
                    &dest_dir,
                    dest_name_override.as_deref(),
                    policy,
                    known_size,
                    known_mtime,
                    &cancel,
                    &mut staging,
                    attempt,
                    &mut on_progress,
                )
                .await;

                match res {
                    Ok(outcome) => return Ok(outcome),
                    Err(err) => {
                        let transport_err = is_transport_error(&err);
                        let cancelled = cancel.load(Ordering::Acquire);
                        if transport_err {
                            this.drop_broken_client(&mut slot).await;
                        } else if cancelled
                            // Always drop the cancelled client (its pipeline may have unread replies)
                            // and invalidate the shared SSH handle if the channel already closed.
                            && let Some(old) = slot.take()
                            && old.is_closed()
                        {
                            old.acquired.mark_broken();
                            this.inner
                                .shared
                                .invalidate_handle(&old.acquired.handle)
                                .await;
                        }
                        if transport_err && !cancelled && attempt < MAX_TRANSFER_RETRIES {
                            attempt += 1;
                            if !wait_retry_backoff(attempt, &cancel).await {
                                staging.cleanup_on_abort().await;
                                return Err("Transfer cancelled".to_string());
                            }
                            continue;
                        }
                        staging.cleanup_on_abort().await;
                        return Err(err);
                    }
                }
            }
        })
    }

    /// Pipelined `SSH_FXP_STAT` for a batch of remote paths in a single network round-trip.
    pub fn stat_paths_batch(
        &self,
        remote_paths: Vec<String>,
    ) -> Result<Vec<Result<Option<SftpStat>, String>>, String> {
        if remote_paths.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let res = stat_paths_batch_with_client(client, &remote_paths).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Download a batch of small remote files (`<= SMALL_FILE_BATCH_MAX_BYTES`) pipelined across
    /// a single SFTP channel: all `OPEN`s in RTT 1, all `READ` + EOF probes in RTT 2, and all
    /// `CLOSE`s in RTT 3 overlapped with atomic local disk writes.
    pub fn download_small_files_batch(
        &self,
        items: Vec<SmallDownloadRequest>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Vec<Result<TransferOutcome, String>>, String> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let res = download_small_files_batch_with_client(client, &items, &cancel).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Upload a batch of small local files (`<= SMALL_FILE_BATCH_MAX_BYTES`) pipelined across a
    /// single SFTP channel: all `OPEN`s in RTT 1, all `WRITE` + `CLOSE` + `SETSTAT` in RTT 2,
    /// and all `posix-rename` commits in RTT 3.
    pub fn upload_small_files_batch(
        &self,
        items: Vec<SmallUploadRequest>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Vec<Result<TransferOutcome, String>>, String> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let res = upload_small_files_batch_with_client(client, &items, &cancel).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                this.drop_broken_client(&mut slot).await;
            }
            res
        })
    }

    /// Upload a local regular file to `remote_path` with live progress, cancellation, conflict
    /// policy, atomic `.fjord.part` + `posix-rename` staging, automatic retry + resume on
    /// transport drops, parent `mkdir -p`, and best-effort `mtime` preservation.
    pub fn upload_file_streaming<F>(
        &self,
        local_path: PathBuf,
        remote_path: String,
        policy: TransferConflictPolicy,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<TransferOutcome, String>
    where
        F: FnMut(TransferProgress),
    {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let mut staging = UploadStaging::default();
            let mut attempt: u8 = 0;

            loop {
                if cancel.load(Ordering::Acquire) {
                    return Err("Transfer cancelled".to_string());
                }
                let client = match this.ensure_client(&mut slot).await {
                    Ok(c) => c,
                    Err(err)
                        if is_sftp_subsystem_unavailable(&err)
                            && this.inner.shared.allow_scp_fallback.load(Ordering::Acquire) =>
                    {
                        let shared_handle = this.inner.shared.live_handle().await;
                        let effective_cfg = this.inner.shared.effective_config(&this.inner.config);
                        let (outcome, captured_pwd) = crate::scp::scp_upload_file_async(
                            &effective_cfg,
                            shared_handle.as_ref(),
                            &local_path,
                            &remote_path,
                            &cancel,
                            on_progress,
                        )
                        .await?;
                        if let Some(pwd) = captured_pwd {
                            this.inner.shared.store_session_password(pwd);
                        }
                        return Ok(outcome);
                    }
                    Err(err) => {
                        if attempt < MAX_TRANSFER_RETRIES
                            && !cancel.load(Ordering::Acquire)
                            && is_transport_error(&err)
                        {
                            attempt += 1;
                            if !wait_retry_backoff(attempt, &cancel).await {
                                return Err("Transfer cancelled".to_string());
                            }
                            continue;
                        }
                        return Err(err);
                    }
                };

                let res = upload_file_streaming_with_client(
                    client,
                    &local_path,
                    &remote_path,
                    policy,
                    &cancel,
                    &mut staging,
                    attempt,
                    &mut on_progress,
                )
                .await;

                match res {
                    Ok(outcome) => return Ok(outcome),
                    Err(err) => {
                        let transport_err = is_transport_error(&err);
                        let cancelled = cancel.load(Ordering::Acquire);
                        if transport_err {
                            this.drop_broken_client(&mut slot).await;
                        } else if cancelled
                            && staging.stream_desynced
                            // Drop only when the cancel drain timed out or failed and left
                            // unread responses on the wire; synchronized cancels stay reusable
                            // so the `.fjord.part` cleanup below can remove the staging file.
                            && let Some(old) = slot.take()
                            && old.is_closed()
                        {
                            old.acquired.mark_broken();
                            this.inner
                                .shared
                                .invalidate_handle(&old.acquired.handle)
                                .await;
                        }
                        if transport_err && !cancelled && attempt < MAX_TRANSFER_RETRIES {
                            attempt += 1;
                            if !wait_retry_backoff(attempt, &cancel).await {
                                // Only clean up `.part` if a live, synchronized channel exists;
                                // never open a new connection or prompt for credentials on cancel.
                                if let Some(part) = staging.remote_part_path.take()
                                    && let Some(c) = slot.as_mut().filter(|c| !c.is_closed())
                                {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        c.remove(&part),
                                    )
                                    .await;
                                }
                                return Err("Transfer cancelled".to_string());
                            }
                            continue;
                        }
                        // Best-effort remote staging cleanup on cancel or permanent failure using
                        // only an already-live, synchronized SFTP channel (bounded timeout so
                        // cancellation never hangs on a stalled link).
                        if let Some(part) = staging.remote_part_path.take()
                            && let Some(c) = slot.as_mut().filter(|c| !c.is_closed())
                        {
                            let cleanup = tokio::time::timeout(
                                Duration::from_millis(500),
                                c.remove(&part),
                            )
                            .await;
                            if cleanup.is_err() {
                                // Timed out waiting for cleanup reply -> channel is now out of sync.
                                let _ = slot.take();
                            }
                        }
                        return Err(err);
                    }
                }
            }
        })
    }
}

/// Sleep for the retry backoff duration in short slices so cancellation responds immediately.
async fn wait_retry_backoff(attempt: u8, cancel: &AtomicBool) -> bool {
    let idx = (attempt.saturating_sub(1) as usize).min(RETRY_BACKOFF_MS.len() - 1);
    let total_ms = RETRY_BACKOFF_MS[idx];
    let mut waited = 0u64;
    while waited < total_ms {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let step = 50u64.min(total_ms - waited);
        tokio::time::sleep(Duration::from_millis(step)).await;
        waited += step;
    }
    !cancel.load(Ordering::Acquire)
}

#[derive(Default)]
struct DownloadStaging {
    write_path: Option<PathBuf>,
    final_path: Option<PathBuf>,
    staged_rename: bool,
    initial_start_offset: u64,
    active_elapsed: Duration,
}

impl DownloadStaging {
    async fn cleanup_on_abort(&mut self) {
        if (self.staged_rename || self.initial_start_offset == 0)
            && let Some(path) = self.write_path.take()
        {
            let _ = tokio::fs::remove_file(&path).await;
        }
    }
}

#[derive(Default)]
struct UploadStaging {
    target_remote: Option<String>,
    remote_part_path: Option<String>,
    initial_start_offset: u64,
    active_elapsed: Duration,
    stream_desynced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResumeDecision {
    AlreadyComplete,
    ResumeFrom(u64),
    DestinationLarger,
}

fn evaluate_resume_offset(existing_dest_size: u64, source_size: Option<u64>) -> ResumeDecision {
    match source_size {
        Some(total) if existing_dest_size == total => ResumeDecision::AlreadyComplete,
        Some(total) if existing_dest_size > total => ResumeDecision::DestinationLarger,
        _ => ResumeDecision::ResumeFrom(existing_dest_size),
    }
}

fn is_transport_error(err: &str) -> bool {
    err.starts_with("SFTP write failed")
        || err.starts_with("SFTP write timed out")
        || err.starts_with("SFTP read failed")
        || err.starts_with("SFTP read timed out")
        || err.starts_with("SFTP flush failed")
        || err.starts_with("SFTP flush timed out")
        || err.starts_with("SFTP body read failed")
        || err.starts_with("SFTP transport error")
        || err.starts_with("Mismatched SFTP")
        || err.starts_with("Unexpected SFTP")
        || err.starts_with("Invalid SFTP packet")
        || err.starts_with("Truncated SFTP")
        || err.starts_with("Timed out")
        || err.contains("Broken pipe")
        || err.contains("Connection reset")
        || err.contains("unexpected end of file")
        || err.contains("channel closed")
}

/// List a remote directory over SFTP on the shared Tokio runtime.
pub fn list_directory_blocking(config: SshConfig, remote_path: String) -> Result<SftpListing, String> {
    runtime().block_on(list_directory(config, &remote_path))
}

/// Download a remote file safely into `dest_dir`, sanitizing the filename against path traversal.
pub fn download_file_blocking(
    config: SshConfig,
    remote_path: String,
    dest_dir: PathBuf,
) -> Result<PathBuf, String> {
    runtime().block_on(download_file(config, &remote_path, &dest_dir))
}

/// Upload a local file to `remote_path` over SFTP.
pub fn upload_file_blocking(
    config: SshConfig,
    local_path: PathBuf,
    remote_path: String,
) -> Result<(), String> {
    runtime().block_on(upload_file(config, &local_path, &remote_path))
}

/// Create a remote directory over SFTP.
pub fn create_directory_blocking(config: SshConfig, remote_path: String) -> Result<(), String> {
    runtime().block_on(create_directory(config, &remote_path))
}

/// Rename or move a remote file or directory over SFTP.
pub fn rename_entry_blocking(
    config: SshConfig,
    old_path: String,
    new_path: String,
) -> Result<(), String> {
    runtime().block_on(rename_entry(config, &old_path, &new_path))
}

/// Delete a remote file (`SSH_FXP_REMOVE`) or empty directory (`SSH_FXP_RMDIR`) over SFTP.
pub fn delete_entry_blocking(
    config: SshConfig,
    remote_path: String,
    is_dir: bool,
) -> Result<(), String> {
    runtime().block_on(delete_entry(config, &remote_path, is_dir))
}

/// Upload multiple local files and refresh `list_dir` over ONE reused SSH/SFTP connection.
pub fn upload_files_and_list_blocking(
    config: SshConfig,
    files: Vec<(PathBuf, String)>,
    list_dir: String,
) -> Result<(usize, SftpListing), String> {
    runtime().block_on(async move {
        let mut client = open_sftp(&config).await?;
        let mut uploaded = 0usize;
        for (local_path, remote_path) in files {
            upload_file_with_client(&mut client, &local_path, &remote_path).await?;
            uploaded += 1;
        }
        let listing = list_directory_with_client(&mut client, &list_dir).await?;
        Ok((uploaded, listing))
    })
}

/// Create a remote directory and refresh `list_dir` over ONE reused SSH/SFTP connection.
pub fn mkdir_and_list_blocking(
    config: SshConfig,
    target_dir: String,
    list_dir: String,
) -> Result<SftpListing, String> {
    runtime().block_on(async move {
        let mut client = open_sftp(&config).await?;
        client.mkdir(&target_dir).await?;
        list_directory_with_client(&mut client, &list_dir).await
    })
}

/// Rename a remote entry and refresh `list_dir` over ONE reused SSH/SFTP connection.
pub fn rename_and_list_blocking(
    config: SshConfig,
    old_path: String,
    new_path: String,
    list_dir: String,
) -> Result<SftpListing, String> {
    runtime().block_on(async move {
        let mut client = open_sftp(&config).await?;
        client.rename_no_overwrite(&old_path, &new_path).await?;
        list_directory_with_client(&mut client, &list_dir).await
    })
}

/// Delete a remote file or empty folder and refresh `list_dir` over ONE reused SSH/SFTP connection.
pub fn delete_and_list_blocking(
    config: SshConfig,
    target: String,
    is_dir: bool,
    list_dir: String,
) -> Result<SftpListing, String> {
    runtime().block_on(async move {
        let mut client = open_sftp(&config).await?;
        if is_dir {
            client.rmdir(&target).await?;
        } else {
            client.remove(&target).await?;
        }
        list_directory_with_client(&mut client, &list_dir).await
    })
}

/// Validate a single remote file or folder name entered by the user (for mkdir/rename/upload).
pub fn validate_remote_entry_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() || name == "." || name == ".." {
        return Err("Name cannot be empty, '.', or '..'".to_string());
    }
    if name.len() > 255 {
        return Err("Name is too long (max 255 bytes)".to_string());
    }
    if name.contains(['/', '\\', '\0'])
        || name.chars().any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err("Name contains invalid path or control characters".to_string());
    }
    Ok(name.to_string())
}

/// Sanitize a remote filename so downloading cannot escape `dest_dir` via `..`,
/// path separators, Windows drive-relative prefixes (`D:evil.exe`), NTFS Alternate Data
/// Streams (`:`), NUL bytes, or Windows reserved device names (including space-padded forms).
pub fn sanitize_download_name(remote_path: &str) -> Result<String, String> {
    let candidate = remote_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if candidate.is_empty()
        || candidate.len() > 255
        || candidate == "."
        || candidate == ".."
        || candidate.contains('\0')
        || candidate.ends_with('.')
        || candidate.chars().any(|c| {
            c.is_control()
                || is_bidi_override(c)
                || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
    {
        return Err("Refusing unsafe remote filename".to_string());
    }

    let upper_stem = candidate
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let is_windows_reserved = matches!(
        upper_stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_windows_reserved {
        return Err("Refusing Windows reserved device filename".to_string());
    }
    Ok(candidate.to_string())
}

async fn open_sftp_on_existing_handle(
    handle: Arc<Handle<FjordClientHandler>>,
) -> Result<SftpClient, String> {
    if handle.is_closed() {
        return Err("SSH session is closed".to_string());
    }
    let mut channel = tokio::time::timeout(SFTP_OP_TIMEOUT, handle.channel_open_session())
        .await
        .map_err(|_| "Timed out opening multiplexed SFTP channel".to_string())?
        .map_err(|err| format!("Failed to open multiplexed SFTP channel: {err}"))?;

    if let Err(err) = tokio::time::timeout(SFTP_OP_TIMEOUT, channel.request_subsystem(true, "sftp"))
        .await
        .map_err(|_| "Timed out starting SFTP subsystem".to_string())?
    {
        return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}"));
    }

    let subsys_ok = tokio::time::timeout(SFTP_OP_TIMEOUT, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Success => return Ok(()),
                russh::ChannelMsg::Failure => {
                    return Err(format!(
                        "{SFTP_UNAVAILABLE_PREFIX} remote server rejected sftp subsystem"
                    ));
                }
                russh::ChannelMsg::Close | russh::ChannelMsg::Eof => {
                    return Err(format!(
                        "{SFTP_UNAVAILABLE_PREFIX} remote sftp subsystem channel closed"
                    ));
                }
                _ => {}
            }
        }
        Err(format!(
            "{SFTP_UNAVAILABLE_PREFIX} remote sftp subsystem channel closed"
        ))
    })
    .await
    .map_err(|_| "Timed out waiting for SFTP subsystem confirmation".to_string())?;
    if let Err(err) = subsys_ok {
        let _ = channel.close().await;
        return Err(err);
    }

    let acquired = AcquiredSession {
        handle,
        pool_ref: None,
        reused: true,
    };
    let mut client = SftpClient {
        acquired,
        stream: Some(BufStream::with_capacity(
            SFTP_STREAM_BUF_BYTES,
            SFTP_STREAM_BUF_BYTES,
            channel.into_stream(),
        )),
        write_buf: Vec::with_capacity(OPENSSH_WRITE_CHUNK_SIZE + 64),
        io_buf: vec![0u8; OPENSSH_WRITE_CHUNK_SIZE],
        next_id: 1,
        supports_posix_rename: false,
        known_remote_dirs: HashSet::with_capacity(64),
        pending_replies: HashMap::new(),
    };

    let mut init = Vec::with_capacity(5);
    init.push(SSH_FXP_INIT);
    init.extend_from_slice(&3u32.to_be_bytes());
    if let Err(err) = client.write_packet(&init).await {
        return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}"));
    }
    let reply = match client.read_packet().await {
        Ok(r) => r,
        Err(err) => return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}")),
    };
    if reply.first() != Some(&SSH_FXP_VERSION) {
        return Err("Unexpected SFTP server handshake response".to_string());
    }
    let mut rd = PacketReader::new(&reply[1..]);
    let _server_version = rd.u32().unwrap_or(3);
    while rd.remaining() >= 8 {
        let Ok(ext_name) = rd.string() else {
            break;
        };
        let Ok(_ext_data) = rd.bytes() else {
            break;
        };
        if ext_name == "posix-rename@openssh.com" {
            client.supports_posix_rename = true;
        }
    }
    Ok(client)
}

/// Read up to `max_bytes` from a remote file over a multiplexed SFTP channel on an active SSH handle.
pub(crate) async fn read_file_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
    max_bytes: usize,
) -> Result<crate::SessionFileContent, String> {
    let cap = max_bytes.clamp(1, 1024 * 1024);
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let stat = client.stat_optional(path).await?;
    if let Some(st) = stat
        && st.is_dir
    {
        return Err(format!("Remote path `{path}` is a directory"));
    }
    let total_size = stat.map(|s| s.size);

    let file_handle = client.open_file(path, SSH_FXF_READ).await?;

    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut offset = 0u64;
    let mut truncated = false;
    let read_res: Result<(), String> = async {
        while out.len() < cap {
            let remaining = cap - out.len();
            let req_len = remaining.min(CHUNK_SIZE) as u32;
            let id = client.send_read_request(&file_handle, offset, req_len).await?;
            client.flush_stream().await?;
            match client.recv_read_response(id).await? {
                Some((buf, range)) => {
                    if range.is_empty() {
                        break;
                    }
                    let slice = &buf[range];
                    out.extend_from_slice(slice);
                    offset += slice.len() as u64;
                }
                None => break,
            }
        }
        if let Some(sz) = total_size
            && (out.len() as u64) < sz
        {
            truncated = true;
        } else if out.len() >= cap {
            // Probe 1 extra byte to accurately report truncation on pseudo-files (e.g. /proc).
            let id = client.send_read_request(&file_handle, offset, 1).await?;
            client.flush_stream().await?;
            if let Some((_, range)) = client.recv_read_response(id).await?
                && !range.is_empty()
            {
                truncated = true;
            }
        }
        Ok(())
    }
    .await;

    let _ = client.close_handle(&file_handle).await;
    drop(client);
    read_res?;
    Ok(crate::SessionFileContent {
        bytes: out,
        truncated,
        total_size,
    })
}

/// Write `content` to a remote file atomically (via `0600` temp file + rename when possible)
/// over a multiplexed SFTP channel on an active SSH handle.
pub(crate) async fn write_file_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
    content: &[u8],
) -> Result<(), String> {
    if content.len() > 2 * 1024 * 1024 {
        return Err("Refusing remote file write exceeding 2 MiB".to_string());
    }
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let existing_mode = client
        .stat_optional(path)
        .await
        .ok()
        .flatten()
        .map(|s| s.permissions & 0o777);

    // Prefer atomic write via a cryptographically random private sibling temp file + POSIX rename
    // so interruptions never leave a half-written target file and temp names cannot be squatted.
    if let Some((parent, name)) = path.rsplit_once('/')
        && !name.is_empty()
    {
        let mut rnd = [0u8; 16];
        let rand_hex = if getrandom::fill(&mut rnd).is_ok() {
            let mut hex = String::with_capacity(32);
            for b in rnd {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            hex
        } else {
            format!("{}", ATOMIC_PART_SEQ.fetch_add(1, Ordering::Relaxed))
        };
        let tmp_path = if parent.is_empty() {
            format!("/.fjord-mcp-tmp-{rand_hex}")
        } else {
            format!("{parent}/.fjord-mcp-tmp-{rand_hex}")
        };
        let mode = existing_mode.unwrap_or(0o600);
        if let Ok(fh) = client
            .open_file_with_mode(
                &tmp_path,
                SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL,
                Some(mode),
            )
            .await
        {
            let write_res: Result<(), String> = async {
                let mut offset = 0u64;
                for chunk in content.chunks(OPENSSH_WRITE_CHUNK_SIZE) {
                    let id = client.send_write_request(&fh, offset, chunk).await?;
                    client.flush_stream().await?;
                    client.expect_ok_status(id, "write").await?;
                    offset += chunk.len() as u64;
                }
                Ok(())
            }
            .await;
            let close_res = client.close_handle(&fh).await;
            if write_res.is_ok() && close_res.is_ok() {
                if client.rename_file_same_dir(&tmp_path, path).await.is_ok() {
                    drop(client);
                    return Ok(());
                }
                // Rename not supported (e.g. non-POSIX server with existing file): clean up temp
                // file and fall back to direct write below.
                let _ = client.remove(&tmp_path).await;
            } else {
                let _ = client.remove(&tmp_path).await;
                drop(client);
                write_res?;
                return close_res;
            }
        }
    }

    let file_handle = client
        .open_file_with_mode(
            path,
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
            existing_mode.or(Some(0o600)),
        )
        .await?;

    let write_res: Result<(), String> = async {
        let mut offset = 0u64;
        for chunk in content.chunks(OPENSSH_WRITE_CHUNK_SIZE) {
            let id = client.send_write_request(&file_handle, offset, chunk).await?;
            client.flush_stream().await?;
            client.expect_ok_status(id, "write").await?;
            offset += chunk.len() as u64;
        }
        Ok(())
    }
    .await;

    let close_res = client.close_handle(&file_handle).await;
    drop(client);
    write_res?;
    close_res
}

/// Create a brand-new `0600` (`O_CREAT | O_EXCL`) remote file over SFTP (used for private sudo
/// staging files so other local users on the remote host can never read staged content).
pub(crate) async fn write_file_private_new_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
    content: &[u8],
) -> Result<(), String> {
    if content.len() > 2 * 1024 * 1024 {
        return Err("Refusing remote file write exceeding 2 MiB".to_string());
    }
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let file_handle = client
        .open_file_with_mode(
            path,
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL,
            Some(0o600),
        )
        .await?;

    let write_res: Result<(), String> = async {
        let mut offset = 0u64;
        for chunk in content.chunks(OPENSSH_WRITE_CHUNK_SIZE) {
            let id = client.send_write_request(&file_handle, offset, chunk).await?;
            client.flush_stream().await?;
            client.expect_ok_status(id, "write").await?;
            offset += chunk.len() as u64;
        }
        Ok(())
    }
    .await;

    let close_res = client.close_handle(&file_handle).await;
    if write_res.is_err() || close_res.is_err() {
        let _ = client.remove(path).await;
    }
    drop(client);
    write_res?;
    close_res
}

/// Remove a remote file over a multiplexed SFTP channel.
pub(crate) async fn remove_file_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
) -> Result<(), String> {
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let res = client.remove(path).await;
    drop(client);
    res
}

/// Resolve a remote path canonically via SFTP `SSH_FXP_REALPATH`.
pub(crate) async fn realpath_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
) -> Result<String, String> {
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let res = client.realpath(path).await;
    drop(client);
    res
}

/// Query remote path metadata via SFTP `SSH_FXP_LSTAT` (`Ok(None)` strictly on `SSH_FX_NO_SUCH_FILE`).
pub(crate) async fn lstat_on_handle(
    handle: Arc<Handle<FjordClientHandler>>,
    path: &str,
) -> Result<Option<crate::RemoteFileStat>, String> {
    let mut client = open_sftp_on_existing_handle(handle).await?;
    let res = client.lstat_optional(path).await.map(|opt| {
        opt.map(|s| crate::RemoteFileStat {
            size: s.size,
            permissions: s.permissions,
            is_dir: s.is_dir,
            is_symlink: s.is_symlink,
        })
    });
    drop(client);
    res
}

async fn open_sftp(config: &SshConfig) -> Result<SftpClient, String> {
    let (client, _) = open_sftp_with_shared(config, None, None).await?;
    Ok(client)
}

async fn open_sftp_with_shared(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    shared_transport: Option<&SftpSharedTransport>,
) -> Result<(SftpClient, Option<Zeroizing<String>>), String> {
    let mut sink = |_bytes: &[u8]| {};
    let (acquired, mut channel, captured_password) =
        open_sftp_session_channel(config, shared_handle, &mut sink).await?;
    if let Some(shared) = shared_transport {
        shared
            .store_handle_if_needed(Arc::clone(&acquired.handle))
            .await;
        if let Some(ref pwd) = captured_password {
            shared.store_session_password(pwd.clone());
        }
    }
    if let Err(err) = tokio::time::timeout(SFTP_OP_TIMEOUT, channel.request_subsystem(true, "sftp"))
        .await
        .map_err(|_| "Timed out starting SFTP subsystem".to_string())?
    {
        acquired.release().await;
        return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}"));
    }

    // RFC 4254 §6.5: wait explicitly for `SSH_MSG_CHANNEL_SUCCESS` vs `SSH_MSG_CHANNEL_FAILURE`
    // so servers without `sftp-server` (e.g. Dropbear, embedded routers) trigger instant SCP
    // fallback instead of stalling on `SSH_FXP_INIT`.
    let subsys_ok = tokio::time::timeout(SFTP_OP_TIMEOUT, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Success => return Ok(()),
                russh::ChannelMsg::Failure => {
                    return Err(format!(
                        "{SFTP_UNAVAILABLE_PREFIX} remote server rejected sftp subsystem"
                    ));
                }
                russh::ChannelMsg::Close | russh::ChannelMsg::Eof => {
                    return Err(format!(
                        "{SFTP_UNAVAILABLE_PREFIX} remote sftp subsystem channel closed"
                    ));
                }
                _ => {}
            }
        }
        Err(format!(
            "{SFTP_UNAVAILABLE_PREFIX} remote sftp subsystem channel closed"
        ))
    })
    .await
    .map_err(|_| "Timed out waiting for SFTP subsystem confirmation".to_string())?;
    if let Err(err) = subsys_ok {
        let _ = channel.close().await;
        acquired.release().await;
        return Err(err);
    }

    let mut client = SftpClient {
        acquired,
        stream: Some(BufStream::with_capacity(
            SFTP_STREAM_BUF_BYTES,
            SFTP_STREAM_BUF_BYTES,
            channel.into_stream(),
        )),
        write_buf: Vec::with_capacity(OPENSSH_WRITE_CHUNK_SIZE + 64),
        io_buf: vec![0u8; OPENSSH_WRITE_CHUNK_SIZE],
        next_id: 1,
        supports_posix_rename: false,
        known_remote_dirs: HashSet::with_capacity(64),
        pending_replies: HashMap::new(),
    };

    // Send SSH_FXP_INIT (version 3).
    let mut init = Vec::with_capacity(5);
    init.push(SSH_FXP_INIT);
    init.extend_from_slice(&3u32.to_be_bytes());
    if let Err(err) = client.write_packet(&init).await {
        return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}"));
    }

    let reply = match client.read_packet().await {
        Ok(r) => r,
        Err(err) => return Err(format!("{SFTP_UNAVAILABLE_PREFIX} {err}")),
    };
    if reply.first() != Some(&SSH_FXP_VERSION) {
        return Err("Unexpected SFTP server handshake response".to_string());
    }
    let mut rd = PacketReader::new(&reply[1..]);
    let _server_version = rd.u32().unwrap_or(3);
    while rd.remaining() >= 8 {
        let Ok(ext_name) = rd.string() else {
            break;
        };
        let Ok(_ext_data) = rd.bytes() else {
            break;
        };
        if ext_name == "posix-rename@openssh.com" {
            client.supports_posix_rename = true;
        }
    }
    Ok((client, captured_password))
}

pub async fn list_directory(config: SshConfig, remote_path: &str) -> Result<SftpListing, String> {
    let mut client = open_sftp(&config).await?;
    list_directory_with_client(&mut client, remote_path).await
}

async fn list_directory_with_client(
    client: &mut SftpClient,
    remote_path: &str,
) -> Result<SftpListing, String> {
    let canonical = client
        .realpath(if remote_path.is_empty() { "." } else { remote_path })
        .await?;
    let handle = client.opendir(&canonical).await?;

    let mut entries = Vec::new();
    const MAX_DIR_ENTRIES: usize = 50_000;
    const MAX_READDIR_ROUNDS: usize = 10_000;
    const MAX_LISTING_BYTES: usize = 32 * 1024 * 1024;
    let mut total_name_bytes: usize = 0;
    let mut rounds: usize = 0;
    while let Some(batch) = client.readdir(&handle).await? {
        rounds += 1;
        if batch.is_empty() || rounds > MAX_READDIR_ROUNDS {
            break;
        }
        for entry in batch {
            if entry.name != "." && entry.name != ".." {
                total_name_bytes = total_name_bytes.saturating_add(entry.name.len());
                if total_name_bytes > MAX_LISTING_BYTES {
                    break;
                }
                entries.push(entry);
                if entries.len() >= MAX_DIR_ENTRIES {
                    break;
                }
            }
        }
        if entries.len() >= MAX_DIR_ENTRIES || total_name_bytes > MAX_LISTING_BYTES {
            break;
        }
    }
    let _ = client.close_handle(&handle).await;

    // Resolve symlinks (bounded) via `SSH_FXP_STAT` so symlinks to directories (e.g. `current -> releases/...`)
    // can be navigated cleanly while still displaying as symlinks and refusing recursive symlink loops.
    let mut resolved_symlinks = 0usize;
    for entry in &mut entries {
        if entry.is_symlink && resolved_symlinks < MAX_SYMLINK_STATS_PER_DIR {
            resolved_symlinks += 1;
            let full = join_remote_path(&canonical, &entry.name);
            match client.stat_optional(&full).await {
                Ok(Some(target)) => {
                    entry.is_dir = target.is_dir;
                    if !target.is_dir {
                        // `READDIR` reports the symlink path length as `size`, not the target file's size.
                        entry.size = target.size;
                    }
                }
                Ok(None) => {}
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(_) => {}
            }
        }
    }

    entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase()));

    Ok(SftpListing {
        path: canonical,
        entries,
    })
}

fn is_safe_readdir_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
}

async fn read_bounded_dir_entries(
    client: &mut SftpClient,
    remote_dir: &str,
    max_entries: usize,
) -> Result<Vec<SftpEntry>, String> {
    const MAX_READDIR_ROUNDS: usize = 10_000;
    const MAX_LISTING_BYTES: usize = 32 * 1024 * 1024;
    let handle = client.opendir(remote_dir).await?;
    let mut children = Vec::new();
    let mut rounds: usize = 0;
    let mut total_name_bytes: usize = 0;
    while let Some(batch) = client.readdir(&handle).await? {
        rounds += 1;
        if batch.is_empty() || rounds > MAX_READDIR_ROUNDS {
            break;
        }
        for entry in batch {
            if !is_safe_readdir_entry_name(&entry.name) {
                continue;
            }
            total_name_bytes = total_name_bytes.saturating_add(entry.name.len());
            if total_name_bytes > MAX_LISTING_BYTES {
                break;
            }
            children.push(entry);
            if children.len() >= max_entries {
                break;
            }
        }
        if children.len() >= max_entries || total_name_bytes > MAX_LISTING_BYTES {
            break;
        }
    }
    let _ = client.close_handle(&handle).await;
    Ok(children)
}

async fn delete_dir_recursive_with_client(
    client: &mut SftpClient,
    remote_dir: &str,
    depth: usize,
    deleted_count: &mut usize,
) -> Result<(), String> {
    if depth > MAX_RECURSIVE_DEPTH {
        return Err("Refusing recursive delete beyond maximum directory depth (32)".to_string());
    }
    if *deleted_count >= MAX_RECURSIVE_ENTRIES {
        return Err(format!(
            "Refusing recursive delete exceeding {MAX_RECURSIVE_ENTRIES} items"
        ));
    }
    let remaining_budget = MAX_RECURSIVE_ENTRIES.saturating_sub(*deleted_count);
    let children = read_bounded_dir_entries(client, remote_dir, remaining_budget).await?;

    for child in children {
        if *deleted_count >= MAX_RECURSIVE_ENTRIES {
            return Err(format!(
                "Refusing recursive delete exceeding {MAX_RECURSIVE_ENTRIES} items"
            ));
        }
        let child_path = join_remote_path(remote_dir, &child.name);
        if child.is_dir && !child.is_symlink {
            Box::pin(delete_dir_recursive_with_client(
                client,
                &child_path,
                depth + 1,
                deleted_count,
            ))
            .await?;
        } else {
            // Never follow symlinks during recursive delete; unlink the symlink itself.
            client.remove(&child_path).await?;
            *deleted_count += 1;
        }
    }
    client.rmdir(remote_dir).await?;
    *deleted_count += 1;
    Ok(())
}

async fn walk_remote_tree_streaming_with_client<F>(
    client: &mut SftpClient,
    root_dir: &str,
    cancel: &AtomicBool,
    on_dir_batch: &mut F,
) -> Result<usize, String>
where
    F: FnMut(&str, Vec<RemoteTreeEntry>) -> bool,
{
    let mut pending = std::collections::VecDeque::new();
    pending.push_back((root_dir.to_string(), Vec::<String>::new(), 0usize));
    let mut total_emitted = 0usize;

    while let Some((cur_dir, rel_prefix, depth)) = pending.pop_front() {
        if cancel.load(Ordering::Acquire) || total_emitted >= MAX_STREAMING_TREE_ENTRIES {
            break;
        }
        if depth > MAX_RECURSIVE_DEPTH {
            continue;
        }
        let remaining_budget = MAX_STREAMING_TREE_ENTRIES.saturating_sub(total_emitted);
        let children = match read_bounded_dir_entries(client, &cur_dir, remaining_budget).await {
            Ok(c) => c,
            Err(err) if depth == 0 || is_transport_error(&err) => return Err(err),
            Err(_) => continue,
        };
        if cancel.load(Ordering::Acquire) {
            break;
        }

        let mut batch = Vec::with_capacity(children.len());
        for child in children {
            if total_emitted >= MAX_STREAMING_TREE_ENTRIES || child.is_symlink {
                continue;
            }
            let Ok(safe_seg) = sanitize_download_name(&child.name) else {
                continue;
            };
            let mut rel = rel_prefix.clone();
            rel.push(safe_seg);
            let child_path = join_remote_path(&cur_dir, &child.name);
            if child.is_dir {
                batch.push(RemoteTreeEntry {
                    remote_path: child_path.clone(),
                    rel_components: rel.clone(),
                    size: 0,
                    mtime: child.mtime,
                    is_dir: true,
                });
                if depth < MAX_RECURSIVE_DEPTH {
                    pending.push_back((child_path, rel, depth + 1));
                }
            } else {
                batch.push(RemoteTreeEntry {
                    remote_path: child_path,
                    rel_components: rel,
                    size: child.size,
                    mtime: child.mtime,
                    is_dir: false,
                });
            }
            total_emitted += 1;
        }

        if !on_dir_batch(&cur_dir, batch) {
            break;
        }
    }

    Ok(total_emitted)
}

async fn collect_remote_tree_with_client(
    client: &mut SftpClient,
    remote_dir: &str,
    rel_prefix: &[String],
    depth: usize,
    out: &mut Vec<RemoteTreeEntry>,
) -> Result<(), String> {
    if depth > MAX_RECURSIVE_DEPTH || out.len() >= MAX_RECURSIVE_ENTRIES {
        return Ok(());
    }
    let remaining_budget = MAX_RECURSIVE_ENTRIES.saturating_sub(out.len());
    let children = read_bounded_dir_entries(client, remote_dir, remaining_budget).await?;

    for child in children {
        if out.len() >= MAX_RECURSIVE_ENTRIES || child.is_symlink {
            continue;
        }
        let Ok(safe_seg) = sanitize_download_name(&child.name) else {
            continue;
        };
        let mut rel = rel_prefix.to_vec();
        rel.push(safe_seg);
        let child_path = join_remote_path(remote_dir, &child.name);
        if child.is_dir {
            out.push(RemoteTreeEntry {
                remote_path: child_path.clone(),
                rel_components: rel.clone(),
                size: 0,
                mtime: child.mtime,
                is_dir: true,
            });
            Box::pin(collect_remote_tree_with_client(
                client,
                &child_path,
                &rel,
                depth + 1,
                out,
            ))
            .await?;
        } else {
            out.push(RemoteTreeEntry {
                remote_path: child_path,
                rel_components: rel,
                size: child.size,
                mtime: child.mtime,
                is_dir: false,
            });
        }
    }
    Ok(())
}

const MAX_KNOWN_REMOTE_DIRS: usize = 4096;

async fn ensure_remote_parent_dirs(
    client: &mut SftpClient,
    remote_path: &str,
) -> Result<(), String> {
    let parent = parent_remote_path(remote_path);
    if parent.is_empty() || parent == "." || parent == "/" {
        return Ok(());
    }
    if client.known_remote_dirs.contains(&parent) {
        return Ok(());
    }
    match client.stat_optional(&parent).await {
        Ok(Some(st)) if st.is_dir => {
            client.remember_remote_dir(&parent);
            return Ok(());
        }
        Ok(Some(_)) => {
            return Err(format!(
                "Remote parent path exists and is not a directory: {parent}"
            ));
        }
        Ok(None) => {}
        Err(err) if is_transport_error(&err) => return Err(err),
        Err(_) => {}
    }
    let mut acc = if parent.starts_with('/') {
        String::from("/")
    } else {
        String::new()
    };
    for seg in parent.split('/').filter(|s| !s.is_empty()) {
        if !acc.is_empty() && !acc.ends_with('/') {
            acc.push('/');
        }
        acc.push_str(seg);
        if client.known_remote_dirs.contains(&acc) {
            continue;
        }
        match client.stat_optional(&acc).await {
            Ok(Some(st)) if st.is_dir => {
                client.remember_remote_dir(&acc);
            }
            Ok(Some(_)) => {
                return Err(format!(
                    "Remote path exists and is not a directory: {acc}"
                ));
            }
            Ok(None) => match client.mkdir(&acc).await {
                Ok(()) => client.remember_remote_dir(&acc),
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(_) => {
                    // May have raced with another parallel transfer worker creating the same dir.
                    if let Ok(Some(st)) = client.stat_optional(&acc).await {
                        if st.is_dir {
                            client.remember_remote_dir(&acc);
                        } else {
                            return Err(format!(
                                "Remote path exists and is not a directory: {acc}"
                            ));
                        }
                    }
                }
            },
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(_) => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn download_file_streaming_with_client<F>(
    client: &mut SftpClient,
    remote_path: &str,
    dest_dir: &Path,
    dest_name_override: Option<&str>,
    policy: TransferConflictPolicy,
    known_size: Option<u64>,
    known_mtime: Option<u64>,
    cancel: &AtomicBool,
    staging: &mut DownloadStaging,
    attempt: u8,
    on_progress: &mut F,
) -> Result<TransferOutcome, String>
where
    F: FnMut(TransferProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }
    let safe_name = match dest_name_override {
        Some(name) => sanitize_download_name(name)?,
        None => sanitize_download_name(remote_path)?,
    };
    ensure_real_dest_dir(dest_dir).await?;

    // Reuse `known_size` from the directory listing/tree walk on non-resume transfers so small
    // files skip an extra `SSH_FXP_STAT` round-trip. Always stat for Resume, conditional overwrite
    // when mtime is missing, or retry attempts to verify current remote size.
    let needs_stat = attempt > 0
        || policy == TransferConflictPolicy::Resume
        || known_size.is_none()
        || (matches!(
            policy,
            TransferConflictPolicy::OverwriteIfNewer
                | TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer
        ) && known_mtime.is_none());
    let (mut total_size, remote_mtime) = if !needs_stat {
        (known_size, known_mtime)
    } else {
        let st = client.stat_optional(remote_path).await?;
        (st.as_ref().map(|s| s.size), st.and_then(|s| s.mtime).or(known_mtime))
    };

    let direct_dest = dest_dir.join(&safe_name);

    let (file, write_path, final_path, start_offset, staged_rename) =
        if let Some(existing_write) = staging.write_path.clone() {
            // Auto-retry: resume writing into the same staging/destination file from its on-disk length.
            let lmeta = tokio::fs::symlink_metadata(&existing_write)
                .await
                .map_err(|e| format!("Could not inspect {}: {e}", existing_write.display()))?;
            if !lmeta.file_type().is_file() {
                return Err("Refusing to resume into symlink or non-regular file".to_string());
            }
            let mut existing_len = lmeta.len();
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            #[cfg(windows)]
            {
                opts.custom_flags(0x0020_0000);
            }
            let mut f = opts
                .open(&existing_write)
                .await
                .map_err(|e| format!("Could not reopen {} for resume: {e}", existing_write.display()))?;
            verify_reopened_regular_file(&f, &lmeta).await?;
            // If the remote file shrank mid-transfer, truncate the staging file and restart from 0
            // instead of leaving stale trailing bytes.
            if total_size.is_some_and(|t| existing_len > t) {
                f.set_len(0)
                    .await
                    .map_err(|e| format!("Could not truncate {} for retry: {e}", existing_write.display()))?;
                existing_len = 0;
                staging.initial_start_offset = 0;
            }
            f.seek(std::io::SeekFrom::Start(existing_len))
                .await
                .map_err(|e| format!("Could not seek {} for resume: {e}", existing_write.display()))?;
            let final_p = staging
                .final_path
                .clone()
                .unwrap_or_else(|| direct_dest.clone());
            (f, existing_write, final_p, existing_len, staging.staged_rename)
        } else {
            let local_meta = tokio::fs::symlink_metadata(&direct_dest).await.ok();
            let (f, wp, fp, off, staged) = if let Some(lmeta) = local_meta {
                if !matches!(
                    policy,
                    TransferConflictPolicy::Skip | TransferConflictPolicy::Rename
                ) {
                    if lmeta.file_type().is_dir() {
                        return Err(format!(
                            "Cannot overwrite local directory with file: {}",
                            direct_dest.display()
                        ));
                    }
                    if lmeta.file_type().is_symlink() {
                        return Err("Refusing to overwrite symlink at destination".to_string());
                    }
                }
                let local_mtime = lmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                if should_skip_by_policy(policy, total_size, remote_mtime, lmeta.len(), local_mtime) {
                    let reason = match policy {
                        TransferConflictPolicy::Skip => "already exists",
                        TransferConflictPolicy::OverwriteIfNewer => "local file is newer or same",
                        TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {
                            "same size and not newer"
                        }
                        _ => "skipped",
                    };
                    return Ok(TransferOutcome {
                        bytes_transferred: 0,
                        dest_path: direct_dest.display().to_string(),
                        skipped: true,
                        resumed_from: 0,
                        retries: attempt,
                        skip_reason: Some(reason.to_string()),
                        elapsed_ms: 0,
                    });
                }
                match policy {
                    TransferConflictPolicy::Skip => unreachable!("handled above"),
                    TransferConflictPolicy::Rename => {
                        let (f, chosen) = create_unique_private_file(dest_dir, &safe_name).await?;
                        (f, chosen.clone(), chosen, 0u64, false)
                    }
                    TransferConflictPolicy::Resume => {
                        if !lmeta.file_type().is_file() {
                            return Err("Refusing to resume into symlink or non-regular file".to_string());
                        }
                        let existing_len = lmeta.len();
                        match evaluate_resume_offset(existing_len, total_size) {
                            ResumeDecision::AlreadyComplete => {
                                let total = total_size.unwrap_or(existing_len);
                                on_progress(TransferProgress {
                                    transferred: total,
                                    total: Some(total),
                                    session_transferred: 0,
                                    elapsed_ms: 0,
                                });
                                return Ok(TransferOutcome {
                                    bytes_transferred: 0,
                                    dest_path: direct_dest.display().to_string(),
                                    skipped: false,
                                    resumed_from: existing_len,
                                    retries: attempt,
                                    skip_reason: None,
                                    elapsed_ms: 0,
                                });
                            }
                            ResumeDecision::DestinationLarger => {
                                return Err(
                                    "Cannot resume: local file is larger than remote file (choose Overwrite instead)"
                                        .to_string(),
                                );
                            }
                            ResumeDecision::ResumeFrom(_) => {}
                        }
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.write(true);
                        #[cfg(unix)]
                        {
                            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                        }
                        #[cfg(windows)]
                        {
                            opts.custom_flags(0x0020_0000);
                        }
                        let mut f = opts
                            .open(&direct_dest)
                            .await
                            .map_err(|e| format!("Could not open {} for resume: {e}", direct_dest.display()))?;
                        verify_reopened_regular_file(&f, &lmeta).await?;
                        f.seek(std::io::SeekFrom::Start(existing_len))
                            .await
                            .map_err(|e| format!("Could not seek {} for resume: {e}", direct_dest.display()))?;
                        (f, direct_dest.clone(), direct_dest, existing_len, false)
                    }
                    TransferConflictPolicy::Overwrite
                    | TransferConflictPolicy::OverwriteIfNewer
                    | TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {
                        // Stage into a unique private `.fjord.part` sibling so a failed or cancelled
                        // download never corrupts the existing file and retries can resume seamlessly.
                        let part_name = format!(".{safe_name}.fjord.part");
                        let (f, part_path) = create_unique_private_file(dest_dir, &part_name).await?;
                        (f, part_path, direct_dest, 0u64, true)
                    }
                }
            } else {
                // Stage new files via `.fjord.part` too so partial files never appear in the target
                // folder and interrupted downloads can automatically resume across retries.
                let part_name = format!(".{safe_name}.fjord.part");
                let (f, part_path) = create_unique_private_file(dest_dir, &part_name).await?;
                (f, part_path, direct_dest, 0u64, true)
            };
            staging.write_path = Some(wp.clone());
            staging.final_path = Some(fp.clone());
            staging.staged_rename = staged;
            staging.initial_start_offset = off;
            (f, wp, fp, off, staged)
        };

    let handle = client.open_file(remote_path, SSH_FXF_READ).await?;
    let mut writer = BufWriter::with_capacity(LOCAL_IO_BUF_BYTES, file);

    // Measure elapsed transfer time starting strictly when active file streaming begins
    // (after SSH/SFTP connection, password/MFA prompts, conflict checks, and remote open).
    let attempt_start = Instant::now();

    on_progress(TransferProgress {
        transferred: start_offset,
        total: total_size,
        session_transferred: start_offset.saturating_sub(staging.initial_start_offset),
        elapsed_ms: staging.active_elapsed.as_millis() as u64,
    });

    const MAX_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
    let mut written_offset = start_offset;
    let mut last_report = Instant::now();

    let copy_res: Result<(), String> = async {
        // Always read until the server explicitly reports `SSH_FX_EOF` (never skip reading on
        // `total_size == Some(0)` or stop early on a short read, because remote files may grow
        // after `READDIR`, be virtual files, or come from servers omitting `ATTR_SIZE` or capping
        // individual read responses below `CHUNK_SIZE`).
        let mut next_request_offset = start_offset;
        let mut in_flight: VecDeque<(u32, u64)> = VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);

        loop {
            if cancel.load(Ordering::Acquire) {
                return Err("Transfer cancelled".to_string());
            }
            let mut queued_any = false;
            if in_flight.is_empty()
                || in_flight.len() <= SFTP_PIPELINE_DEPTH.saturating_sub(SFTP_READ_REFILL_BATCH)
            {
                while in_flight.len() < SFTP_PIPELINE_DEPTH {
                    if let Some(total) = total_size
                        && next_request_offset >= total
                        && (!in_flight.is_empty() || queued_any)
                    {
                        break;
                    }
                    let req_id = client
                        .send_read_request(&handle, next_request_offset, CHUNK_SIZE as u32)
                        .await?;
                    in_flight.push_back((req_id, next_request_offset));
                    next_request_offset += CHUNK_SIZE as u64;
                    queued_any = true;
                    if let Some(total) = total_size
                        && next_request_offset >= total
                    {
                        // Pipeline an EOF probe right behind the final chunk for small files so
                        // we avoid an extra full network RTT just to confirm `SSH_FX_EOF`.
                        if total > 0 && in_flight.len() < SFTP_PIPELINE_DEPTH {
                            let eof_id = client
                                .send_read_request(&handle, total, CHUNK_SIZE as u32)
                                .await?;
                            in_flight.push_back((eof_id, total));
                            next_request_offset = total.saturating_add(CHUNK_SIZE as u64);
                        }
                        break;
                    }
                }
            }
            if queued_any {
                client.flush_stream().await?;
            }

            let Some((expected_id, expected_offset)) = in_flight.pop_front() else {
                break;
            };

            match client.recv_read_response(expected_id).await? {
                Some((reply_buf, data_range)) if !data_range.is_empty() => {
                    let bytes = &reply_buf[data_range];
                    if bytes.len() > CHUNK_SIZE {
                        return Err(format!(
                            "SFTP transport error: server returned oversized read chunk ({} > {})",
                            bytes.len(),
                            CHUNK_SIZE
                        ));
                    }
                    if expected_offset == written_offset {
                        let new_total = written_offset.saturating_add(bytes.len() as u64);
                        if new_total > MAX_DOWNLOAD_BYTES {
                            return Err(
                                "SFTP transport error: remote file exceeds 16 GiB safety limit"
                                    .to_string(),
                            );
                        }
                        writer
                            .write_all(bytes)
                            .await
                            .map_err(|e| format!("Local write failed: {e}"))?;
                        written_offset = new_total;
                        if total_size.is_some_and(|t| written_offset > t) {
                            // Remote file grew beyond the stale listing size; switch to open-ended
                            // progress until `SSH_FX_EOF` confirms the real final length.
                            total_size = None;
                        }

                        if last_report.elapsed() >= Duration::from_millis(60) {
                            last_report = Instant::now();
                            let active_ms =
                                (staging.active_elapsed + attempt_start.elapsed()).as_millis()
                                    as u64;
                            on_progress(TransferProgress {
                                transferred: written_offset,
                                total: total_size,
                                session_transferred: written_offset
                                    .saturating_sub(staging.initial_start_offset),
                                elapsed_ms: active_ms,
                            });
                        }

                        // A short read does not guarantee EOF (servers may cap read sizes or the
                        // file may have grown). If our next pipelined request already targets
                        // `written_offset` (the EOF probe), keep it in flight; otherwise drain
                        // speculative higher-offset requests and continue from `written_offset`.
                        if bytes.len() < CHUNK_SIZE {
                            let next_matches_written = in_flight
                                .front()
                                .is_some_and(|&(_, off)| off == written_offset);
                            if !next_matches_written {
                                while let Some((drain_id, _)) = in_flight.pop_front() {
                                    client.recv_read_response(drain_id).await?;
                                }
                                next_request_offset = written_offset;
                            }
                        }
                    }
                }
                _ => {
                    while let Some((drain_id, _)) = in_flight.pop_front() {
                        client.recv_read_response(drain_id).await?;
                    }
                    break;
                }
            }
        }
        writer.flush().await.map_err(|e| format!("Flush failed: {e}"))
    }
    .await;

    staging.active_elapsed += attempt_start.elapsed();

    let skip_close = copy_res.as_ref().is_err_and(|e| is_transport_error(e))
        || cancel.load(Ordering::Acquire);
    if !skip_close {
        let _ = client.close_handle(&handle).await;
    }

    if let Err(err) = copy_res {
        // Flush any buffered bytes to the staging file before returning so an automatic retry
        // resumes from the maximum already-received offset.
        let _ = writer.flush().await;
        drop(writer);
        return Err(err);
    }
    let inner_file = writer.into_inner();

    // Best-effort preservation of the remote modification timestamp on the downloaded file
    // before closing / atomically renaming it into place.
    if let Some(mtime) = remote_mtime {
        let std_file = inner_file.into_std().await;
        let ts = std::time::UNIX_EPOCH + Duration::from_secs(mtime);
        let _ = std_file.set_modified(ts);
        drop(std_file);
    } else {
        drop(inner_file);
    }

    if staged_rename {
        // Refuse overwriting a symlink at the destination path.
        if let Ok(meta) = tokio::fs::symlink_metadata(&final_path).await
            && meta.file_type().is_symlink()
        {
            return Err("Refusing to overwrite symlink at destination".to_string());
        }
        if let Err(err) = tokio::fs::rename(&write_path, &final_path).await {
            return Err(format!("Could not finalize downloaded file: {err}"));
        }
    }
    // Clear staging tracker now that the final destination is committed.
    staging.write_path = None;

    let elapsed_ms = staging.active_elapsed.as_millis() as u64;
    let session_bytes = written_offset.saturating_sub(staging.initial_start_offset);
    crate::profiler::record_sftp_transfer(
        "download",
        session_bytes,
        elapsed_ms,
        SFTP_PIPELINE_DEPTH,
        attempt,
    );
    on_progress(TransferProgress {
        transferred: written_offset,
        total: Some(written_offset),
        session_transferred: session_bytes,
        elapsed_ms,
    });

    Ok(TransferOutcome {
        bytes_transferred: session_bytes,
        dest_path: final_path.display().to_string(),
        skipped: false,
        resumed_from: staging.initial_start_offset,
        retries: attempt,
        skip_reason: None,
        elapsed_ms,
    })
}

async fn stat_paths_batch_with_client(
    client: &mut SftpClient,
    remote_paths: &[String],
) -> Result<Vec<Result<Option<SftpStat>, String>>, String> {
    let mut ids = Vec::with_capacity(remote_paths.len());
    for path in remote_paths {
        let id = client.send_stat_request(path).await?;
        ids.push(id);
    }
    client.flush_stream().await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        match client.recv_stat_response(id).await {
            Ok(st) => out.push(Ok(st)),
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(err) => out.push(Err(err)),
        }
    }
    Ok(out)
}

fn write_small_file_atomic_blocking(
    dest_dir: &Path,
    safe_name: &str,
    direct_dest: &Path,
    bytes: &[u8],
    mtime: Option<u64>,
    rename_if_exists: bool,
) -> Result<PathBuf, String> {
    use std::io::Write as _;

    // Helper for allocating a unique private file without following symlinks.
    let create_private = |dir: &Path, base_name: &str| -> Result<(std::fs::File, PathBuf), String> {
        let (stem, ext) = match base_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
            _ => (base_name, None),
        };
        let pid = std::process::id();
        for attempt in 0..1024u32 {
            let candidate_name = if attempt == 0 {
                base_name.to_string()
            } else {
                let seq = ATOMIC_PART_SEQ.fetch_add(1, Ordering::Relaxed);
                match ext {
                    Some(e) => format!("{stem}-{pid:x}-{seq:x}.{e}"),
                    None => format!("{stem}-{pid:x}-{seq:x}"),
                }
            };
            let candidate = dir.join(candidate_name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            match opts.open(&candidate) {
                Ok(f) => return Ok((f, candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!("Could not create {}: {err}", candidate.display()));
                }
            }
        }
        Err(format!("Could not allocate unique file in {}", dir.display()))
    };

    if rename_if_exists && std::fs::symlink_metadata(direct_dest).is_ok() {
        let (mut f, chosen) = create_private(dest_dir, safe_name)?;
        f.write_all(bytes)
            .map_err(|e| format!("Local write failed: {e}"))?;
        if let Some(ts) = mtime {
            let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(ts));
        }
        drop(f);
        return Ok(chosen);
    }

    let seq = ATOMIC_PART_SEQ.fetch_add(1, Ordering::Relaxed);
    let part_name = format!(".{safe_name}.{:x}-{seq:x}.fjord.part", std::process::id());
    let (mut f, part_path) = create_private(dest_dir, &part_name)?;
    if let Err(err) = f.write_all(bytes) {
        drop(f);
        let _ = std::fs::remove_file(&part_path);
        return Err(format!("Local write failed: {err}"));
    }
    if let Some(ts) = mtime {
        let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(ts));
    }
    drop(f);

    if let Ok(meta) = std::fs::symlink_metadata(direct_dest)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&part_path);
        return Err("Refusing to overwrite symlink at destination".to_string());
    }
    if let Err(err) = std::fs::rename(&part_path, direct_dest) {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!("Could not finalize downloaded file: {err}"));
    }
    Ok(direct_dest.to_path_buf())
}

async fn download_small_files_batch_with_client(
    client: &mut SftpClient,
    items: &[SmallDownloadRequest],
    cancel: &AtomicBool,
) -> Result<Vec<Result<TransferOutcome, String>>, String> {
    let batch_start = Instant::now();
    let n = items.len();
    let mut outcomes: Vec<Option<Result<TransferOutcome, String>>> = vec![None; n];

    // Pre-flight destination validation & local conflict policy in ONE blocking task.
    struct PreflightOk {
        idx: usize,
        dest_dir: PathBuf,
        safe_name: String,
        direct_dest: PathBuf,
        rename_if_exists: bool,
    }
    enum PreflightEntry {
        Ready(PreflightOk),
        Done(Result<TransferOutcome, String>),
    }

    let preflight_items: Vec<(PathBuf, u64, Option<u64>, TransferConflictPolicy)> = items
        .iter()
        .map(|it| (it.dest_path.clone(), it.known_size, it.known_mtime, it.policy))
        .collect();
    let preflight_results = tokio::task::spawn_blocking(move || {
        let mut checked_dirs: HashSet<PathBuf> = HashSet::new();
        let mut out = Vec::with_capacity(preflight_items.len());
        for (idx, (dest_path, known_size, known_mtime, policy)) in
            preflight_items.into_iter().enumerate()
        {
            let Some(dest_dir) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
                out.push(PreflightEntry::Done(Err(format!(
                    "Invalid download destination path: {}",
                    dest_path.display()
                ))));
                continue;
            };
            let dest_dir = dest_dir.to_path_buf();
            let Some(raw_name) = dest_path.file_name().and_then(|s| s.to_str()) else {
                out.push(PreflightEntry::Done(Err(format!(
                    "Invalid download filename: {}",
                    dest_path.display()
                ))));
                continue;
            };
            let safe_name = match sanitize_download_name(raw_name) {
                Ok(s) => s,
                Err(e) => {
                    out.push(PreflightEntry::Done(Err(e)));
                    continue;
                }
            };
            if !checked_dirs.contains(&dest_dir) {
                match std::fs::symlink_metadata(&dest_dir) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                        out.push(PreflightEntry::Done(Err(format!(
                            "Refusing symlinked or non-directory download folder: {}",
                            dest_dir.display()
                        ))));
                        continue;
                    }
                    Ok(_) => {
                        checked_dirs.insert(dest_dir.clone());
                    }
                    Err(err) => {
                        out.push(PreflightEntry::Done(Err(format!(
                            "Download folder unavailable ({}): {err}",
                            dest_dir.display()
                        ))));
                        continue;
                    }
                }
            }
            let direct_dest = dest_dir.join(&safe_name);
            if let Ok(lmeta) = std::fs::symlink_metadata(&direct_dest) {
                if !matches!(
                    policy,
                    TransferConflictPolicy::Skip | TransferConflictPolicy::Rename
                ) {
                    if lmeta.file_type().is_dir() {
                        out.push(PreflightEntry::Done(Err(format!(
                            "Cannot overwrite local directory with file: {}",
                            direct_dest.display()
                        ))));
                        continue;
                    }
                    if lmeta.file_type().is_symlink() {
                        out.push(PreflightEntry::Done(Err(
                            "Refusing to overwrite symlink at destination".to_string(),
                        )));
                        continue;
                    }
                }
                let local_mtime = lmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                if should_skip_by_policy(
                    policy,
                    Some(known_size),
                    known_mtime,
                    lmeta.len(),
                    local_mtime,
                ) {
                    let reason = match policy {
                        TransferConflictPolicy::Skip => "already exists",
                        TransferConflictPolicy::OverwriteIfNewer => "local file is newer or same",
                        TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {
                            "same size and not newer"
                        }
                        _ => "skipped",
                    };
                    out.push(PreflightEntry::Done(Ok(TransferOutcome {
                        bytes_transferred: 0,
                        dest_path: direct_dest.display().to_string(),
                        skipped: true,
                        resumed_from: 0,
                        retries: 0,
                        skip_reason: Some(reason.to_string()),
                        elapsed_ms: 0,
                    })));
                    continue;
                }
            }
            out.push(PreflightEntry::Ready(PreflightOk {
                idx,
                dest_dir,
                safe_name,
                direct_dest,
                rename_if_exists: policy == TransferConflictPolicy::Rename,
            }));
        }
        out
    })
    .await
    .map_err(|e| format!("Local preflight task failed: {e}"))?;

    let mut ready = Vec::with_capacity(n);
    for (idx, entry) in preflight_results.into_iter().enumerate() {
        match entry {
            PreflightEntry::Done(res) => outcomes[idx] = Some(res),
            PreflightEntry::Ready(ok) => ready.push(ok),
        }
    }

    if ready.is_empty() {
        return Ok(outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
            .collect());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }

    // RTT 1: Pipeline `SSH_FXP_OPEN` for every ready file in ONE flush.
    let mut open_reqs: Vec<(PreflightOk, u32)> = Vec::with_capacity(ready.len());
    for ok in ready {
        let req_id = client
            .send_open_request(&items[ok.idx].remote_path, SSH_FXF_READ, None)
            .await?;
        open_reqs.push((ok, req_id));
    }
    client.flush_stream().await?;

    struct OpenedFile {
        ok: PreflightOk,
        handle: Vec<u8>,
        read1_id: u32,
        eof_probe_id: Option<u32>,
    }
    let mut opened = Vec::with_capacity(open_reqs.len());
    for (ok, req_id) in open_reqs {
        match client.recv_open_response(req_id).await {
            Ok(handle) => opened.push((ok, handle)),
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(err) => outcomes[ok.idx] = Some(Err(err)),
        }
    }
    if opened.is_empty() {
        return Ok(outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
            .collect());
    }

    // RTT 2: Pipeline `SSH_FXP_READ(0, 32K)` + `SSH_FXP_READ(known_size, 32K)` (EOF probe)
    // for EVERY opened file in ONE flush.
    let mut read_reqs: Vec<OpenedFile> = Vec::with_capacity(opened.len());
    for (ok, handle) in opened {
        let known_size = items[ok.idx].known_size;
        let read1_id = client
            .send_read_request(&handle, 0, CHUNK_SIZE as u32)
            .await?;
        let eof_probe_id = if known_size > 0 {
            Some(
                client
                    .send_read_request(&handle, known_size, CHUNK_SIZE as u32)
                    .await?,
            )
        } else {
            None
        };
        read_reqs.push(OpenedFile {
            ok,
            handle,
            read1_id,
            eof_probe_id,
        });
    }
    client.flush_stream().await?;

    struct DownloadedFile {
        ok: PreflightOk,
        handle: Vec<u8>,
        bytes: Result<Vec<u8>, String>,
    }
    let mut downloaded = Vec::with_capacity(read_reqs.len());
    for rf in read_reqs {
        let known_size = items[rf.ok.idx].known_size;
        let mut buf: Vec<u8> = Vec::with_capacity(known_size as usize);
        let mut file_err: Option<String> = None;
        let mut hit_eof = false;

        match client.recv_read_response(rf.read1_id).await {
            Ok(Some((reply, range))) if !range.is_empty() => {
                buf.extend_from_slice(&reply[range]);
            }
            Ok(_) => {
                hit_eof = true;
            }
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(err) => file_err = Some(err),
        }

        if let Some(eof_id) = rf.eof_probe_id {
            match client.recv_read_response(eof_id).await {
                Ok(Some((reply, range))) if !range.is_empty() => {
                    // Only append if this probe offset matches our exact buffer length (grown file);
                    // if the server short-read the first chunk, discard and drain sequentially below.
                    if file_err.is_none() && !hit_eof && buf.len() as u64 == known_size {
                        buf.extend_from_slice(&reply[range]);
                    }
                }
                Ok(_) => {
                    if buf.len() as u64 == known_size {
                        hit_eof = true;
                    }
                }
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(err) => {
                    if file_err.is_none() {
                        file_err = Some(err);
                    }
                }
            }
        }

        // If the server capped chunk sizes (short read) or the file grew past `known_size`,
        // drain any remaining bytes until explicit `SSH_FX_EOF` so no file is ever truncated.
        while file_err.is_none() && !hit_eof {
            if cancel.load(Ordering::Acquire) {
                file_err = Some("Transfer cancelled".to_string());
                break;
            }
            let next_id = client
                .send_read_request(&rf.handle, buf.len() as u64, CHUNK_SIZE as u32)
                .await?;
            client.flush_stream().await?;
            match client.recv_read_response(next_id).await {
                Ok(Some((reply, range))) if !range.is_empty() => {
                    buf.extend_from_slice(&reply[range]);
                }
                Ok(_) => hit_eof = true,
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(err) => file_err = Some(err),
            }
        }

        downloaded.push(DownloadedFile {
            ok: rf.ok,
            handle: rf.handle,
            bytes: match file_err {
                Some(e) => Err(e),
                None => Ok(buf),
            },
        });
    }

    // RTT 3: Pipeline ALL `SSH_FXP_CLOSE` requests in ONE flush AND overlap local atomic disk
    // writes while the close packets are in flight over the network!
    let mut close_ids = Vec::with_capacity(downloaded.len());
    for df in &downloaded {
        close_ids.push(client.send_close_request(&df.handle).await?);
    }
    client.flush_stream().await?;

    struct DiskWriteJob {
        idx: usize,
        dest_dir: PathBuf,
        safe_name: String,
        direct_dest: PathBuf,
        mtime: Option<u64>,
        rename_if_exists: bool,
        bytes_res: Result<Vec<u8>, String>,
    }

    let write_jobs: Vec<DiskWriteJob> = downloaded
        .into_iter()
        .map(|df| {
            let idx = df.ok.idx;
            DiskWriteJob {
                idx,
                dest_dir: df.ok.dest_dir,
                safe_name: df.ok.safe_name,
                direct_dest: df.ok.direct_dest,
                mtime: items[idx].known_mtime,
                rename_if_exists: df.ok.rename_if_exists,
                bytes_res: df.bytes,
            }
        })
        .collect();

    let disk_results = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(write_jobs.len());
        for job in write_jobs {
            let res = match job.bytes_res {
                Ok(bytes) => {
                    let len = bytes.len() as u64;
                    write_small_file_atomic_blocking(
                        &job.dest_dir,
                        &job.safe_name,
                        &job.direct_dest,
                        &bytes,
                        job.mtime,
                        job.rename_if_exists,
                    )
                    .map(|final_path| (final_path, len))
                }
                Err(err) => Err(err),
            };
            out.push((job.idx, res));
        }
        out
    })
    .await
    .map_err(|e| format!("Local batch write task failed: {e}"))?;

    for close_id in close_ids {
        client
            .recv_status_ignoring_app_err(close_id, "close")
            .await?;
    }

    let elapsed_ms = batch_start.elapsed().as_millis() as u64;
    let per_file_ms = (elapsed_ms / (disk_results.len().max(1) as u64)).max(1);
    for (idx, res) in disk_results {
        match res {
            Ok((final_path, len)) => {
                crate::profiler::record_sftp_transfer(
                    "download",
                    len,
                    per_file_ms,
                    SMALL_FILE_BATCH_MAX_ITEMS,
                    0,
                );
                outcomes[idx] = Some(Ok(TransferOutcome {
                    bytes_transferred: len,
                    dest_path: final_path.display().to_string(),
                    skipped: false,
                    resumed_from: 0,
                    retries: 0,
                    skip_reason: None,
                    elapsed_ms: per_file_ms,
                }));
            }
            Err(err) => outcomes[idx] = Some(Err(err)),
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
        .collect())
}

async fn upload_small_files_batch_with_client(
    client: &mut SftpClient,
    items: &[SmallUploadRequest],
    cancel: &AtomicBool,
) -> Result<Vec<Result<TransferOutcome, String>>, String> {
    let batch_start = Instant::now();
    let n = items.len();
    let mut outcomes: Vec<Option<Result<TransferOutcome, String>>> = vec![None; n];

    struct LoadedUpload {
        idx: usize,
        bytes: Vec<u8>,
        mtime: Option<u64>,
        mode: Option<u32>,
    }

    let paths: Vec<PathBuf> = items.iter().map(|i| i.local_path.clone()).collect();
    let loaded_raw = tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut out = Vec::with_capacity(paths.len());
        for (idx, path) in paths.into_iter().enumerate() {
            let lmeta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    out.push((idx, Err(format!("Could not stat {}: {e}", path.display()))));
                    continue;
                }
            };
            if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                out.push((
                    idx,
                    Err(format!(
                        "Refusing symlink or non-regular file: {}",
                        path.display()
                    )),
                ));
                continue;
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = match opts.open(&path) {
                Ok(f) => f,
                Err(e) => {
                    out.push((idx, Err(format!("Could not open {}: {e}", path.display()))));
                    continue;
                }
            };
            let meta = match f.metadata() {
                Ok(m) => m,
                Err(e) => {
                    out.push((idx, Err(format!("Could not stat {}: {e}", path.display()))));
                    continue;
                }
            };
            let mut bytes = Vec::with_capacity(meta.len().min(SMALL_FILE_BATCH_MAX_BYTES) as usize);
            if let Err(e) = f.read_to_end(&mut bytes) {
                out.push((idx, Err(format!("Local read failed: {e}"))));
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                Some(meta.permissions().mode() & 0o777)
            };
            #[cfg(not(unix))]
            let mode: Option<u32> = None;
            out.push((idx, Ok((bytes, mtime, mode))));
        }
        out
    })
    .await
    .map_err(|e| format!("Local batch read task failed: {e}"))?;

    let mut loaded = Vec::with_capacity(n);
    for (idx, res) in loaded_raw {
        match res {
            Ok((bytes, mtime, mode)) => loaded.push(LoadedUpload {
                idx,
                bytes,
                mtime,
                mode,
            }),
            Err(err) => outcomes[idx] = Some(Err(err)),
        }
    }
    if loaded.is_empty() {
        return Ok(outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
            .collect());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }

    // Ensure unique remote parent directories once (leveraging `known_remote_dirs` cache).
    let mut ensured_parents: HashSet<String> = HashSet::new();
    for item in &loaded {
        let parent = parent_remote_path(&items[item.idx].remote_path);
        if ensured_parents.insert(parent) {
            ensure_remote_parent_dirs(client, &items[item.idx].remote_path).await?;
        }
    }

    let use_part = client.supports_posix_rename;
    let open_flags = SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC;

    struct OpenUploadReq {
        loaded: LoadedUpload,
        write_remote: String,
        target_remote: String,
        req_id: u32,
    }
    // RTT 1: Pipeline `SSH_FXP_OPEN` for every file in ONE flush.
    let mut open_reqs = Vec::with_capacity(loaded.len());
    for lu in loaded {
        let target_remote = items[lu.idx].remote_path.clone();
        let write_remote = if use_part {
            let parent = parent_remote_path(&target_remote);
            let orig_name = target_remote.rsplit('/').next().unwrap_or("upload");
            let seq = ATOMIC_PART_SEQ.fetch_add(1, Ordering::Relaxed);
            let part_name = format!(".{orig_name}.{:x}-{seq:x}.fjord.part", std::process::id());
            join_remote_path(&parent, &part_name)
        } else {
            target_remote.clone()
        };
        let req_id = client
            .send_open_request(&write_remote, open_flags, lu.mode)
            .await?;
        open_reqs.push(OpenUploadReq {
            loaded: lu,
            write_remote,
            target_remote,
            req_id,
        });
    }
    client.flush_stream().await?;

    struct OpenedUpload {
        loaded: LoadedUpload,
        write_remote: String,
        target_remote: String,
        handle: Vec<u8>,
    }
    let mut opened = Vec::with_capacity(open_reqs.len());
    for req in open_reqs {
        match client.recv_open_response(req.req_id).await {
            Ok(handle) => opened.push(OpenedUpload {
                loaded: req.loaded,
                write_remote: req.write_remote,
                target_remote: req.target_remote,
                handle,
            }),
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(err) => outcomes[req.loaded.idx] = Some(Err(err)),
        }
    }
    if opened.is_empty() {
        return Ok(outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
            .collect());
    }

    // RTT 2: Pipeline `SSH_FXP_WRITE` + `SSH_FXP_CLOSE` + `SSH_FXP_SETSTAT(mtime)` for EVERY
    // opened file in ONE flush!
    struct WriteUploadReq {
        idx: usize,
        bytes_len: u64,
        write_remote: String,
        target_remote: String,
        write_ids: Vec<u32>,
        close_id: u32,
        mtime_id: Option<u32>,
    }
    let write_chunk = if client.supports_posix_rename {
        OPENSSH_WRITE_CHUNK_SIZE
    } else {
        CHUNK_SIZE
    };
    let mut write_reqs = Vec::with_capacity(opened.len());
    for ou in opened {
        let mut write_ids = Vec::new();
        let mut off = 0usize;
        while off < ou.loaded.bytes.len() {
            let end = (off + write_chunk).min(ou.loaded.bytes.len());
            let wid = client
                .send_write_request(&ou.handle, off as u64, &ou.loaded.bytes[off..end])
                .await?;
            write_ids.push(wid);
            off = end;
        }
        let close_id = client.send_close_request(&ou.handle).await?;
        let mtime_id = if let Some(mtime) = ou.loaded.mtime {
            Some(
                client
                    .send_setstat_mtime_request(&ou.write_remote, mtime)
                    .await?,
            )
        } else {
            None
        };
        write_reqs.push(WriteUploadReq {
            idx: ou.loaded.idx,
            bytes_len: ou.loaded.bytes.len() as u64,
            write_remote: ou.write_remote,
            target_remote: ou.target_remote,
            write_ids,
            close_id,
            mtime_id,
        });
    }
    client.flush_stream().await?;

    struct ReadyToCommit {
        idx: usize,
        bytes_len: u64,
        write_remote: String,
        target_remote: String,
    }
    let mut to_commit = Vec::with_capacity(write_reqs.len());
    for wr in write_reqs {
        let mut first_err: Option<String> = None;
        for wid in wr.write_ids {
            match client.expect_ok_status(wid, "write").await {
                Ok(()) => {}
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        client
            .recv_status_ignoring_app_err(wr.close_id, "close")
            .await?;
        if let Some(mid) = wr.mtime_id {
            client
                .recv_status_ignoring_app_err(mid, "setstat")
                .await?;
        }
        if let Some(err) = first_err {
            outcomes[wr.idx] = Some(Err(err));
        } else {
            to_commit.push(ReadyToCommit {
                idx: wr.idx,
                bytes_len: wr.bytes_len,
                write_remote: wr.write_remote,
                target_remote: wr.target_remote,
            });
        }
    }

    // RTT 3: Pipeline `posix-rename@openssh.com` for all staged files in ONE flush.
    let elapsed_ms = batch_start.elapsed().as_millis() as u64;
    let per_file_ms = (elapsed_ms / (to_commit.len().max(1) as u64)).max(1);
    if use_part && !to_commit.is_empty() {
        let mut rename_reqs = Vec::with_capacity(to_commit.len());
        for c in to_commit {
            let rid = client
                .send_posix_rename_request(&c.write_remote, &c.target_remote)
                .await?;
            rename_reqs.push((c, rid));
        }
        client.flush_stream().await?;
        for (c, rid) in rename_reqs {
            match client.expect_ok_status(rid, "rename").await {
                Ok(()) => {
                    crate::profiler::record_sftp_transfer(
                        "upload",
                        c.bytes_len,
                        per_file_ms,
                        SMALL_FILE_BATCH_MAX_ITEMS,
                        0,
                    );
                    outcomes[c.idx] = Some(Ok(TransferOutcome {
                        bytes_transferred: c.bytes_len,
                        dest_path: c.target_remote,
                        skipped: false,
                        resumed_from: 0,
                        retries: 0,
                        skip_reason: None,
                        elapsed_ms: per_file_ms,
                    }));
                }
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(err) => outcomes[c.idx] = Some(Err(err)),
            }
        }
    } else {
        for c in to_commit {
            crate::profiler::record_sftp_transfer(
                "upload",
                c.bytes_len,
                per_file_ms,
                SMALL_FILE_BATCH_MAX_ITEMS,
                0,
            );
            outcomes[c.idx] = Some(Ok(TransferOutcome {
                bytes_transferred: c.bytes_len,
                dest_path: c.target_remote,
                skipped: false,
                resumed_from: 0,
                retries: 0,
                skip_reason: None,
                elapsed_ms: per_file_ms,
            }));
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|o| o.unwrap_or_else(|| Err("Internal batch error".to_string())))
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn upload_file_streaming_with_client<F>(
    client: &mut SftpClient,
    local_path: &Path,
    remote_path: &str,
    policy: TransferConflictPolicy,
    cancel: &AtomicBool,
    staging: &mut UploadStaging,
    attempt: u8,
    on_progress: &mut F,
) -> Result<TransferOutcome, String>
where
    F: FnMut(TransferProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }
    staging.stream_desynced = false;
    let mut file = open_regular_file_nofollow(local_path).await?;
    let meta = file
        .metadata()
        .await
        .map_err(|e| format!("Could not stat {}: {e}", local_path.display()))?;
    let local_size = meta.len();
    let local_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    #[cfg(unix)]
    let local_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let local_mode: Option<u32> = None;

    ensure_remote_parent_dirs(client, remote_path).await?;

    let mut target_remote = staging
        .target_remote
        .clone()
        .unwrap_or_else(|| remote_path.to_string());
    let mut start_offset = 0u64;
    let mut open_flags = SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC;
    let mut allow_atomic_part = client.supports_posix_rename;

    if attempt == 0 {
        // On unconditional `Overwrite`, skip the extra `SSH_FXP_STAT` round-trip completely.
        if policy != TransferConflictPolicy::Overwrite
            && let Some(existing) = client.stat_optional(&target_remote).await?
        {
            if existing.is_dir
                && !matches!(
                    policy,
                    TransferConflictPolicy::Skip | TransferConflictPolicy::Rename
                )
            {
                return Err(format!(
                    "Cannot overwrite remote directory with file: {target_remote}"
                ));
            }
            if should_skip_by_policy(
                policy,
                Some(local_size),
                local_mtime,
                existing.size,
                existing.mtime,
            ) {
                let reason = match policy {
                    TransferConflictPolicy::Skip => "already exists",
                    TransferConflictPolicy::OverwriteIfNewer => "remote file is newer or same",
                    TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {
                        "same size and not newer"
                    }
                    _ => "skipped",
                };
                return Ok(TransferOutcome {
                    bytes_transferred: 0,
                    dest_path: target_remote,
                    skipped: true,
                    resumed_from: 0,
                    retries: attempt,
                    skip_reason: Some(reason.to_string()),
                    elapsed_ms: 0,
                });
            }
            match policy {
                TransferConflictPolicy::Skip => unreachable!("handled above"),
                TransferConflictPolicy::Rename => {
                    let parent = parent_remote_path(&target_remote);
                    let orig_name = target_remote.rsplit('/').next().unwrap_or("upload");
                    let (stem, ext) = match orig_name.rsplit_once('.') {
                        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
                        _ => (orig_name, None),
                    };
                    let mut found = None;
                    for candidate_idx in 1..100u32 {
                        let cand_name = match ext {
                            Some(ext) => format!("{stem} ({candidate_idx}).{ext}"),
                            None => format!("{stem} ({candidate_idx})"),
                        };
                        let cand = join_remote_path(&parent, &cand_name);
                        if client.stat_optional(&cand).await?.is_none() {
                            found = Some(cand);
                            break;
                        }
                    }
                    target_remote = found.ok_or_else(|| {
                        format!("Could not allocate a unique remote name for {orig_name}")
                    })?;
                }
                TransferConflictPolicy::Resume => {
                    allow_atomic_part = false;
                    match evaluate_resume_offset(existing.size, Some(local_size)) {
                        ResumeDecision::ResumeFrom(off) => {
                            start_offset = off;
                            open_flags = SSH_FXF_WRITE | SSH_FXF_CREAT;
                            file.seek(std::io::SeekFrom::Start(start_offset))
                                .await
                                .map_err(|e| format!("Local seek failed: {e}"))?;
                        }
                        ResumeDecision::AlreadyComplete => {
                            on_progress(TransferProgress {
                                transferred: local_size,
                                total: Some(local_size),
                                session_transferred: 0,
                                elapsed_ms: 0,
                            });
                            return Ok(TransferOutcome {
                                bytes_transferred: 0,
                                dest_path: target_remote,
                                skipped: false,
                                resumed_from: existing.size,
                                retries: attempt,
                                skip_reason: None,
                                elapsed_ms: 0,
                            });
                        }
                        ResumeDecision::DestinationLarger => {
                            return Err(
                                "Cannot resume: remote file is larger than local file (choose Overwrite instead)"
                                    .to_string(),
                            );
                        }
                    }
                }
                TransferConflictPolicy::Overwrite
                | TransferConflictPolicy::OverwriteIfNewer
                | TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer => {}
            }
        }
        staging.target_remote = Some(target_remote.clone());
        staging.initial_start_offset = start_offset;
        if allow_atomic_part && start_offset == 0 {
            let parent = parent_remote_path(&target_remote);
            let orig_name = target_remote.rsplit('/').next().unwrap_or("upload");
            let seq = ATOMIC_PART_SEQ.fetch_add(1, Ordering::Relaxed);
            let part_name = format!(".{orig_name}.{:x}-{seq:x}.fjord.part", std::process::id());
            staging.remote_part_path = Some(join_remote_path(&parent, &part_name));
        }
    } else {
        // Automatic retry: probe how many bytes reached the server on the previous attempt and
        // resume seamlessly from that offset.
        let active_remote = staging
            .remote_part_path
            .as_deref()
            .unwrap_or(&target_remote);
        if let Some(existing) = client.stat_optional(active_remote).await?
            && !existing.is_dir
            && existing.size > 0
            && existing.size <= local_size
        {
            start_offset = existing.size;
            open_flags = SSH_FXF_WRITE | SSH_FXF_CREAT;
            file.seek(std::io::SeekFrom::Start(start_offset))
                .await
                .map_err(|e| format!("Local seek failed: {e}"))?;
        }
    }

    // Open remote handle — when staging to a `.fjord.part` sibling, gracefully fall back to direct
    // upload if the directory denies creating sibling files (e.g. group-writable target file).
    let (handle, write_remote, using_part) = if let Some(part_remote) =
        staging.remote_part_path.clone()
    {
        match client
            .open_file_with_mode(&part_remote, open_flags, local_mode)
            .await
        {
            Ok(h) => (h, part_remote, true),
            Err(err) if !is_transport_error(&err) => {
                // Retry once if cached parent dir disappeared; otherwise fall back to direct target.
                let parent = parent_remote_path(&target_remote);
                if client.known_remote_dirs.remove(&parent) {
                    ensure_remote_parent_dirs(client, &target_remote).await?;
                    if let Ok(h) = client
                        .open_file_with_mode(&part_remote, open_flags, local_mode)
                        .await
                    {
                        (h, part_remote, true)
                    } else {
                        staging.remote_part_path = None;
                        let h = client
                            .open_file_with_mode(&target_remote, open_flags, local_mode)
                            .await?;
                        (h, target_remote.clone(), false)
                    }
                } else {
                    staging.remote_part_path = None;
                    let h = client
                        .open_file_with_mode(&target_remote, open_flags, local_mode)
                        .await?;
                    (h, target_remote.clone(), false)
                }
            }
            Err(err) => return Err(err),
        }
    } else {
        let h = match client
            .open_file_with_mode(&target_remote, open_flags, local_mode)
            .await
        {
            Ok(h) => h,
            Err(err) if !is_transport_error(&err) => {
                let parent = parent_remote_path(&target_remote);
                if client.known_remote_dirs.remove(&parent) {
                    ensure_remote_parent_dirs(client, &target_remote).await?;
                    client
                        .open_file_with_mode(&target_remote, open_flags, local_mode)
                        .await?
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        };
        (h, target_remote.clone(), false)
    };

    let mut reader = BufReader::with_capacity(LOCAL_IO_BUF_BYTES, file);

    // Measure elapsed transfer time starting strictly when active file streaming begins.
    let attempt_start = Instant::now();

    on_progress(TransferProgress {
        transferred: start_offset,
        total: Some(local_size),
        session_transferred: start_offset.saturating_sub(staging.initial_start_offset),
        elapsed_ms: staging.active_elapsed.as_millis() as u64,
    });

    // Use 64 KiB write chunks on OpenSSH-compatible servers (`posix-rename@openssh.com`) to halve
    // SFTP write/ACK & remote `pwrite()` overhead; keep 32 KiB on minimal SFTP v3 servers.
    let write_chunk = if client.supports_posix_rename {
        OPENSSH_WRITE_CHUNK_SIZE
    } else {
        CHUNK_SIZE
    };

    // Reuse the client's scratch buffer instead of heap-allocating per file.
    let mut buf = std::mem::take(&mut client.io_buf);
    if buf.len() < write_chunk {
        buf.resize(write_chunk, 0);
    }

    let mut offset = start_offset;
    let mut acked_offset = start_offset;
    let mut in_flight: VecDeque<(u32, u64)> = VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);
    let mut last_report = Instant::now();
    let mut close_sent = false;
    let mut first_app_err: Option<String> = None;
    let mut was_cancelled = false;

    let transfer_res: Result<(), String> = async {
        loop {
            if cancel.load(Ordering::Acquire) {
                was_cancelled = true;
                break;
            }
            let n = reader
                .read(&mut buf[..write_chunk])
                .await
                .map_err(|e| format!("Local read failed: {e}"))?;
            if n == 0 {
                break;
            }
            let req_id = client.send_write_request(&handle, offset, &buf[..n]).await?;
            offset += n as u64;
            in_flight.push_back((req_id, offset));

            if in_flight.len() >= SFTP_PIPELINE_DEPTH {
                // Flush once per batch and drain a small ACK batch so consecutive writes pack
                // into full 32 KiB SSH packets without stalling the pipeline.
                client.flush_stream().await?;
                let target_len = SFTP_PIPELINE_DEPTH.saturating_sub(SFTP_UPLOAD_ACK_BATCH);
                let mut had_err = false;
                while in_flight.len() > target_len {
                    let Some((expected_id, end_off)) = in_flight.pop_front() else {
                        break;
                    };
                    match client.expect_ok_status(expected_id, "write").await {
                        Ok(()) => {
                            acked_offset = end_off;
                        }
                        Err(err) if is_transport_error(&err) => return Err(err),
                        Err(err) => {
                            if first_app_err.is_none() {
                                first_app_err = Some(err);
                            }
                            had_err = true;
                            break;
                        }
                    }
                }
                if last_report.elapsed() >= Duration::from_millis(60) {
                    last_report = Instant::now();
                    let active_ms =
                        (staging.active_elapsed + attempt_start.elapsed()).as_millis() as u64;
                    on_progress(TransferProgress {
                        transferred: acked_offset,
                        total: Some(local_size),
                        session_transferred: acked_offset
                            .saturating_sub(staging.initial_start_offset),
                        elapsed_ms: active_ms,
                    });
                }
                if had_err {
                    break;
                }
            }
        }

        if was_cancelled {
            // Bounded quick drain of in-flight write acks + handle close so the SFTP stream stays
            // synchronized and the caller can remove the remote `.fjord.part` file cleanly.
            let drain = tokio::time::timeout(Duration::from_millis(500), async {
                let close_id = client.send_close_request(&handle).await?;
                close_sent = true;
                client.flush_stream().await?;
                while let Some((expected_id, _)) = in_flight.pop_front() {
                    client
                        .recv_status_ignoring_app_err(expected_id, "write")
                        .await?;
                }
                client
                    .recv_status_ignoring_app_err(close_id, "close")
                    .await
            })
            .await;
            if !matches!(drain, Ok(Ok(()))) {
                staging.stream_desynced = true;
            }
            return Err("Transfer cancelled".to_string());
        }

        // Pipeline `SSH_FXP_CLOSE` (and best-effort `SSH_FXP_SETSTAT` mtime) together with
        // the trailing `WRITE` batch in ONE flush.
        let close_id = client.send_close_request(&handle).await?;
        close_sent = true;
        let mtime_id = if first_app_err.is_none()
            && let Some(mtime) = local_mtime
        {
            Some(
                client
                    .send_setstat_mtime_request(&write_remote, mtime)
                    .await?,
            )
        } else {
            None
        };
        client.flush_stream().await?;

        // Drain every in-flight response in order so the reused SFTP stream stays strictly in sync
        // even if one write fails with an application-level error (e.g. disk full).
        while let Some((expected_id, end_off)) = in_flight.pop_front() {
            if cancel.load(Ordering::Acquire) {
                let drain = tokio::time::timeout(Duration::from_millis(500), async {
                    client
                        .recv_status_ignoring_app_err(expected_id, "write")
                        .await?;
                    while let Some((rem_id, _)) = in_flight.pop_front() {
                        client
                            .recv_status_ignoring_app_err(rem_id, "write")
                            .await?;
                    }
                    client
                        .recv_status_ignoring_app_err(close_id, "close")
                        .await?;
                    if let Some(id) = mtime_id {
                        client
                            .recv_status_ignoring_app_err(id, "setstat")
                            .await?;
                    }
                    Ok::<(), String>(())
                })
                .await;
                if !matches!(drain, Ok(Ok(()))) {
                    staging.stream_desynced = true;
                }
                return Err("Transfer cancelled".to_string());
            }
            match client.expect_ok_status(expected_id, "write").await {
                Ok(()) => {
                    acked_offset = end_off;
                }
                Err(err) if is_transport_error(&err) => return Err(err),
                Err(err) => {
                    if first_app_err.is_none() {
                        first_app_err = Some(err);
                    }
                }
            }
        }
        client
            .recv_status_ignoring_app_err(close_id, "close")
            .await?;
        if let Some(id) = mtime_id {
            client
                .recv_status_ignoring_app_err(id, "setstat")
                .await?;
        }
        if let Some(err) = first_app_err {
            return Err(err);
        }
        Ok(())
    }
    .await;

    staging.active_elapsed += attempt_start.elapsed();
    client.io_buf = buf;

    let skip_close = close_sent
        || transfer_res.as_ref().is_err_and(|e| is_transport_error(e))
        || cancel.load(Ordering::Acquire);
    if !skip_close {
        let _ = client.close_handle(&handle).await;
    }
    transfer_res?;

    // Atomically commit the staged `.fjord.part` file onto the target path via `posix-rename`
    // (falling back cleanly to SFTP v3 remove+rename if the server rejects overwrite renames).
    if using_part {
        client
            .commit_staged_overwrite(&write_remote, &target_remote)
            .await?;
        staging.remote_part_path = None;
    }

    let elapsed_ms = staging.active_elapsed.as_millis() as u64;
    let session_bytes = acked_offset.saturating_sub(staging.initial_start_offset);
    crate::profiler::record_sftp_transfer(
        "upload",
        session_bytes,
        elapsed_ms,
        SFTP_PIPELINE_DEPTH,
        attempt,
    );
    on_progress(TransferProgress {
        transferred: acked_offset,
        total: Some(local_size),
        session_transferred: session_bytes,
        elapsed_ms,
    });

    Ok(TransferOutcome {
        bytes_transferred: session_bytes,
        dest_path: target_remote,
        skipped: false,
        resumed_from: staging.initial_start_offset,
        retries: attempt,
        skip_reason: None,
        elapsed_ms,
    })
}

/// Atomically create a new, non-clobbering file in `dest_dir` with `create_new(true)`
/// (`O_CREAT | O_EXCL`) and `0o600` permissions on Unix, eliminating overwrite and symlink TOCTOU races.
async fn create_unique_private_file(
    dest_dir: &Path,
    safe_name: &str,
) -> Result<(tokio::fs::File, PathBuf), String> {
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (safe_name, None),
    };

    for attempt in 0..1000u32 {
        let candidate_name = if attempt == 0 {
            safe_name.to_string()
        } else if let Some(ext) = ext {
            format!("{stem} ({attempt}).{ext}")
        } else {
            format!("{stem} ({attempt})")
        };
        let dest_path = dest_dir.join(&candidate_name);
        if dest_path.parent() != Some(dest_dir)
            || dest_path
                .file_name()
                .and_then(|n| n.to_str())
                != Some(candidate_name.as_str())
        {
            return Err("Refusing unsafe destination path outside download directory".to_string());
        }

        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }

        match opts.open(&dest_path).await {
            Ok(file) => return Ok((file, dest_path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!("Could not create {}: {err}", dest_path.display()));
            }
        }
    }

    Err(format!(
        "Could not allocate a unique download filename for {safe_name}"
    ))
}

pub async fn download_file(
    config: SshConfig,
    remote_path: &str,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let mut client = open_sftp(&config).await?;
    download_file_with_client(&mut client, remote_path, dest_dir).await
}

async fn ensure_real_dest_dir(dest_dir: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(dest_dir).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing symlinked or non-directory download target: {}",
                    dest_dir.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tokio::fs::create_dir_all(dest_dir)
                .await
                .map_err(|e| format!("Could not create download directory: {e}"))?;
            let meta = tokio::fs::symlink_metadata(dest_dir)
                .await
                .map_err(|e| format!("Could not verify download directory: {e}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing symlinked or non-directory download target: {}",
                    dest_dir.display()
                ));
            }
            Ok(())
        }
        Err(err) => Err(format!("Could not inspect download directory: {err}")),
    }
}

async fn verify_reopened_regular_file(
    file: &tokio::fs::File,
    lmeta: &std::fs::Metadata,
) -> Result<(), String> {
    let fmeta = file
        .metadata()
        .await
        .map_err(|e| format!("Could not inspect reopened resume file: {e}"))?;
    if !fmeta.file_type().is_file() {
        return Err("Refusing to resume into symlink or non-regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err("Resume target changed during open".to_string());
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;
    Ok(())
}

async fn download_file_with_client(
    client: &mut SftpClient,
    remote_path: &str,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let safe_name = sanitize_download_name(remote_path)?;
    ensure_real_dest_dir(dest_dir).await?;

    let handle = client.open_file(remote_path, SSH_FXF_READ).await?;

    let (file, dest_path) = create_unique_private_file(dest_dir, &safe_name).await?;
    let mut writer = BufWriter::with_capacity(LOCAL_IO_BUF_BYTES, file);

    // Pipelined SFTP download: keep up to 32 reads (1 MiB window) in flight and batch flushes.
    const MAX_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    let copy_res: Result<(), String> = async {
        let mut next_request_offset = 0u64;
        let mut written_offset = 0u64;
        let mut in_flight: VecDeque<(u32, u64)> = VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);

        loop {
            let mut queued_any = false;
            while in_flight.len() < SFTP_PIPELINE_DEPTH {
                let req_id = client
                    .send_read_request(&handle, next_request_offset, CHUNK_SIZE as u32)
                    .await?;
                in_flight.push_back((req_id, next_request_offset));
                next_request_offset += CHUNK_SIZE as u64;
                queued_any = true;
            }
            if queued_any {
                client.flush_stream().await?;
            }

            let Some((expected_id, expected_offset)) = in_flight.pop_front() else {
                break;
            };

            match client.recv_read_response(expected_id).await? {
                Some((reply_buf, data_range)) if !data_range.is_empty() => {
                    let bytes = &reply_buf[data_range];
                    if bytes.len() > CHUNK_SIZE {
                        return Err(format!(
                            "SFTP transport error: server returned oversized read chunk ({} > {})",
                            bytes.len(),
                            CHUNK_SIZE
                        ));
                    }
                    if expected_offset == written_offset {
                        let new_total = written_offset.saturating_add(bytes.len() as u64);
                        if new_total > MAX_DOWNLOAD_BYTES {
                            return Err(
                                "SFTP transport error: remote file exceeds 4 GiB safety limit"
                                    .to_string(),
                            );
                        }
                        writer
                            .write_all(bytes)
                            .await
                            .map_err(|e| format!("SFTP transport error: local write failed: {e}"))?;
                        written_offset = new_total;

                        // If a server returned a short chunk mid-file, drain any remaining
                        // in-flight replies and resume cleanly from `written_offset` so no gap
                        // can occur.
                        if bytes.len() < CHUNK_SIZE {
                            while let Some((drain_id, _)) = in_flight.pop_front() {
                                client.recv_read_response(drain_id).await?;
                            }
                            next_request_offset = written_offset;
                        }
                    }
                }
                _ => {
                    while let Some((drain_id, _)) = in_flight.pop_front() {
                        client.recv_read_response(drain_id).await?;
                    }
                    break;
                }
            }
        }
        writer.flush().await.map_err(|e| format!("Flush failed: {e}"))
    }
    .await;

    let skip_close = copy_res.as_ref().is_err_and(|e| is_transport_error(e));
    if !skip_close {
        let _ = client.close_handle(&handle).await;
    }
    if let Err(err) = copy_res {
        drop(writer);
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(err);
    }
    Ok(dest_path)
}

/// Open a local regular file for upload without following symlinks (eliminates TOCTOU symlink races).
async fn open_regular_file_nofollow(local_path: &Path) -> Result<tokio::fs::File, String> {
    let lmeta = tokio::fs::symlink_metadata(local_path)
        .await
        .map_err(|e| format!("Could not inspect {}: {e}", local_path.display()))?;
    if !lmeta.file_type().is_file() {
        return Err("Refusing to upload symlink or non-regular file".to_string());
    }

    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): prevents following a symlink/junction race.
        opts.custom_flags(0x0020_0000);
    }

    let file = opts
        .open(local_path)
        .await
        .map_err(|e| format!("Could not open {}: {e}", local_path.display()))?;
    let fmeta = file
        .metadata()
        .await
        .map_err(|e| format!("Could not stat {}: {e}", local_path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err("Refusing to upload symlink or non-regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err("Local file changed while opening for upload".to_string());
        }
    }
    Ok(file)
}

pub async fn upload_file(
    config: SshConfig,
    local_path: &Path,
    remote_path: &str,
) -> Result<(), String> {
    let mut client = open_sftp(&config).await?;
    upload_file_with_client(&mut client, local_path, remote_path).await
}

async fn upload_file_with_client(
    client: &mut SftpClient,
    local_path: &Path,
    remote_path: &str,
) -> Result<(), String> {
    let file = open_regular_file_nofollow(local_path).await?;
    let mut reader = BufReader::with_capacity(LOCAL_IO_BUF_BYTES, file);

    let handle = client
        .open_file(
            remote_path,
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
        )
        .await?;

    // Pipelined SFTP upload: keep up to 32 writes (1 MiB window) in flight with batched flushes.
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut offset = 0u64;
    let mut in_flight: VecDeque<u32> = VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);

    let transfer_res: Result<(), String> = async {
        loop {
            let n = reader
                .read(&mut buf)
                .await
                .map_err(|e| format!("Local read failed: {e}"))?;
            if n == 0 {
                break;
            }
            let req_id = client.send_write_request(&handle, offset, &buf[..n]).await?;
            in_flight.push_back(req_id);
            offset += n as u64;

            if in_flight.len() >= SFTP_PIPELINE_DEPTH
                && let Some(expected_id) = in_flight.pop_front()
            {
                client.flush_stream().await?;
                client.expect_ok_status(expected_id, "write").await?;
            }
        }
        if !in_flight.is_empty() {
            client.flush_stream().await?;
        }
        while let Some(expected_id) = in_flight.pop_front() {
            client.expect_ok_status(expected_id, "write").await?;
        }
        Ok(())
    }
    .await;

    let skip_close = transfer_res.as_ref().is_err_and(|e| is_transport_error(e));
    if !skip_close {
        let _ = client.close_handle(&handle).await;
    }
    transfer_res
}

pub async fn create_directory(config: SshConfig, remote_path: &str) -> Result<(), String> {
    let mut client = open_sftp(&config).await?;
    client.mkdir(remote_path).await
}

pub async fn rename_entry(
    config: SshConfig,
    old_path: &str,
    new_path: &str,
) -> Result<(), String> {
    let mut client = open_sftp(&config).await?;
    client.rename_no_overwrite(old_path, new_path).await
}

pub async fn delete_entry(
    config: SshConfig,
    remote_path: &str,
    is_dir: bool,
) -> Result<(), String> {
    let mut client = open_sftp(&config).await?;
    if is_dir {
        client.rmdir(remote_path).await
    } else {
        client.remove(remote_path).await
    }
}

struct SftpClient {
    acquired: AcquiredSession,
    stream: Option<BufStream<russh::ChannelStream<russh::client::Msg>>>,
    write_buf: Vec<u8>,
    io_buf: Vec<u8>,
    next_id: u32,
    supports_posix_rename: bool,
    known_remote_dirs: HashSet<String>,
    /// Bounded buffer for out-of-order pipelined replies permitted by `draft-ietf-secsh-filexfer-02`.
    pending_replies: HashMap<u32, Vec<u8>>,
}

impl Drop for SftpClient {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                drop(stream);
            } else {
                runtime().spawn(async move {
                    drop(stream);
                });
            }
        }
    }
}

impl SftpClient {
    fn stream_mut(
        &mut self,
    ) -> Result<&mut BufStream<russh::ChannelStream<russh::client::Msg>>, String> {
        self.stream
            .as_mut()
            .ok_or_else(|| "SFTP read failed: channel closed".to_string())
    }

    fn is_closed(&self) -> bool {
        self.acquired.handle.is_closed() || self.stream.is_none()
    }

    fn remember_remote_dir(&mut self, dir: &str) {
        if self.known_remote_dirs.len() >= MAX_KNOWN_REMOTE_DIRS {
            self.known_remote_dirs.clear();
        }
        self.known_remote_dirs.insert(dir.to_string());
    }

    fn take_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn write_buffered_packet(&mut self, flush: bool) -> Result<(), String> {
        let write_buf = &self.write_buf;
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| "SFTP write failed: channel closed".to_string())?;
        tokio::time::timeout(SFTP_OP_TIMEOUT, async {
            stream
                .write_all(write_buf)
                .await
                .map_err(|e| format!("SFTP write failed: {e}"))?;
            if flush {
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("SFTP flush failed: {e}"))?;
            }
            Ok(())
        })
        .await
        .map_err(|_| "SFTP write timed out".to_string())?
    }

    async fn write_packet_raw(&mut self, payload: &[u8], flush: bool) -> Result<(), String> {
        let len = payload.len() as u32;
        self.write_buf.clear();
        self.write_buf.reserve(4 + payload.len());
        self.write_buf.extend_from_slice(&len.to_be_bytes());
        self.write_buf.extend_from_slice(payload);
        self.write_buffered_packet(flush).await
    }

    async fn write_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        self.write_packet_raw(payload, true).await
    }

    async fn flush_stream(&mut self) -> Result<(), String> {
        let stream = self.stream_mut()?;
        tokio::time::timeout(SFTP_OP_TIMEOUT, stream.flush())
            .await
            .map_err(|_| "SFTP flush timed out".to_string())?
            .map_err(|e| format!("SFTP flush failed: {e}"))
    }

    async fn read_packet(&mut self) -> Result<Vec<u8>, String> {
        let stream = self.stream_mut()?;
        tokio::time::timeout(SFTP_OP_TIMEOUT, async {
            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SFTP read failed: {e}"))?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_SFTP_PACKET {
                return Err(format!("Invalid SFTP packet size: {len}"));
            }
            let mut payload = vec![0u8; len];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("SFTP body read failed: {e}"))?;
            Ok(payload)
        })
        .await
        .map_err(|_| "SFTP read timed out".to_string())?
    }

    /// Read the SFTP response matching `expected_id`, buffering out-of-order pipelined responses
    /// cleanly (up to `MAX_PENDING_SFTP_REPLIES`) per `draft-ietf-secsh-filexfer-02`.
    async fn read_packet_for_id(&mut self, expected_id: u32) -> Result<Vec<u8>, String> {
        if let Some(cached) = self.pending_replies.remove(&expected_id) {
            return Ok(cached);
        }
        loop {
            let reply = self.read_packet().await?;
            if reply.len() < 5 {
                return Err("Truncated SFTP response packet".to_string());
            }
            let rid = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]);
            if rid == expected_id {
                return Ok(reply);
            }
            if self.pending_replies.len() >= MAX_PENDING_SFTP_REPLIES {
                return Err(format!(
                    "SFTP transport error: too many out-of-order replies (expected {expected_id}, got {rid})"
                ));
            }
            self.pending_replies.insert(rid, reply);
        }
    }

    async fn realpath(&mut self, path: &str) -> Result<String, String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_REALPATH);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet(&pkt).await?;

        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_NAME => {
                let count = rd.u32()?;
                if count == 0 {
                    return Err("SFTP realpath returned empty result".to_string());
                }
                rd.string()
            }
            SSH_FXP_STATUS => Err(parse_status_error(&mut rd)),
            other => Err(format!("Unexpected SFTP realpath packet: {other}")),
        }
    }

    async fn opendir(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_OPENDIR);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet(&pkt).await?;

        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_HANDLE => rd.bytes(),
            SSH_FXP_STATUS => Err(parse_status_error(&mut rd)),
            other => Err(format!("Unexpected SFTP opendir packet: {other}")),
        }
    }

    async fn readdir(&mut self, handle: &[u8]) -> Result<Option<Vec<SftpEntry>>, String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_READDIR);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        self.write_packet(&pkt).await?;

        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_NAME => {
                const MAX_ENTRY_NAME_BYTES: usize = 4096;
                let count = rd.u32()?;
                let mut out = Vec::with_capacity(count.min(4096) as usize);
                for _ in 0..count {
                    let name = rd.string()?;
                    let longname = rd.string()?;
                    let attrs = rd.attrs()?;
                    if name.len() > MAX_ENTRY_NAME_BYTES {
                        return Err("SFTP server returned excessively long filename".to_string());
                    }
                    let is_symlink = (attrs.permissions & 0o170000) == 0o120000
                        || longname.starts_with('l');
                    let is_dir = (attrs.permissions & 0o170000) == 0o040000
                        || longname.starts_with('d');
                    out.push(SftpEntry {
                        name,
                        is_dir,
                        is_symlink,
                        size: attrs.size,
                        permissions: attrs.permissions,
                        mtime: attrs.mtime,
                    });
                }
                Ok(Some(out))
            }
            SSH_FXP_STATUS => {
                let code = rd.u32()?;
                if code == SSH_FX_EOF {
                    Ok(None)
                } else {
                    let msg = rd.string().unwrap_or_else(|_| format!("status {code}"));
                    Err(format!("SFTP readdir error ({code}): {msg}"))
                }
            }
            other => Err(format!("Unexpected SFTP readdir packet: {other}")),
        }
    }

    async fn send_open_request(
        &mut self,
        path: &str,
        pflags: u32,
        mode: Option<u32>,
    ) -> Result<u32, String> {
        if path.contains('\0') {
            return Err("Refusing SFTP path containing NUL byte".to_string());
        }
        let id = self.take_id();
        let mut pkt = Vec::with_capacity(24 + path.len());
        pkt.push(SSH_FXP_OPEN);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&pflags.to_be_bytes());
        if let Some(perms) = mode {
            pkt.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
            pkt.extend_from_slice(&(perms & 0o777).to_be_bytes());
        } else {
            pkt.extend_from_slice(&0u32.to_be_bytes());
        }
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn recv_open_response(&mut self, expected_id: u32) -> Result<Vec<u8>, String> {
        let reply = self.read_packet_for_id(expected_id).await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let _rid = rd.u32()?;
        match ptype {
            SSH_FXP_HANDLE => rd.bytes(),
            SSH_FXP_STATUS => Err(parse_status_error(&mut rd)),
            other => Err(format!("Unexpected SFTP open packet: {other}")),
        }
    }

    async fn send_stat_request(&mut self, path: &str) -> Result<u32, String> {
        if path.contains('\0') {
            return Err("Refusing SFTP path containing NUL byte".to_string());
        }
        let id = self.take_id();
        let mut pkt = Vec::with_capacity(12 + path.len());
        pkt.push(SSH_FXP_STAT);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn recv_stat_response(&mut self, expected_id: u32) -> Result<Option<SftpStat>, String> {
        let reply = self.read_packet_for_id(expected_id).await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let _rid = rd.u32()?;
        match ptype {
            SSH_FXP_ATTRS => {
                let attrs = rd.attrs()?;
                Ok(Some(SftpStat {
                    size: attrs.size,
                    permissions: attrs.permissions,
                    mtime: attrs.mtime,
                    is_dir: (attrs.permissions & 0o170000) == 0o040000,
                    is_symlink: (attrs.permissions & 0o170000) == 0o120000,
                }))
            }
            SSH_FXP_STATUS => {
                let code = rd.u32()?;
                if code == SSH_FX_NO_SUCH_FILE {
                    Ok(None)
                } else if code == SSH_FX_PERMISSION_DENIED {
                    Err("Permission denied".to_string())
                } else {
                    let msg = rd.string().unwrap_or_else(|_| format!("status {code}"));
                    Err(format!("SFTP stat error ({code}): {msg}"))
                }
            }
            other => Err(format!("Unexpected SFTP stat packet: {other}")),
        }
    }

    async fn send_posix_rename_request(
        &mut self,
        old_path: &str,
        new_path: &str,
    ) -> Result<u32, String> {
        let id = self.take_id();
        let mut pkt = Vec::with_capacity(48 + old_path.len() + new_path.len());
        pkt.push(SSH_FXP_EXTENDED);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, "posix-rename@openssh.com");
        put_str(&mut pkt, old_path);
        put_str(&mut pkt, new_path);
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn open_file(&mut self, path: &str, pflags: u32) -> Result<Vec<u8>, String> {
        self.open_file_with_mode(path, pflags, None).await
    }

    async fn open_file_with_mode(
        &mut self,
        path: &str,
        pflags: u32,
        mode: Option<u32>,
    ) -> Result<Vec<u8>, String> {
        if path.contains('\0') {
            return Err("Refusing SFTP path containing NUL byte".to_string());
        }
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_OPEN);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&pflags.to_be_bytes());
        if let Some(perms) = mode {
            // SFTP v3 applies OPEN ATTRS permissions only when creating a new file (preserving
            // executable bits on uploaded scripts without altering existing remote permissions).
            pkt.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
            pkt.extend_from_slice(&(perms & 0o777).to_be_bytes());
        } else {
            pkt.extend_from_slice(&0u32.to_be_bytes()); // empty ATTRS
        }
        self.write_packet(&pkt).await?;

        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_HANDLE => rd.bytes(),
            SSH_FXP_STATUS => Err(parse_status_error(&mut rd)),
            other => Err(format!("Unexpected SFTP open packet: {other}")),
        }
    }

    async fn send_read_request(
        &mut self,
        handle: &[u8],
        offset: u64,
        len: u32,
    ) -> Result<u32, String> {
        let id = self.take_id();
        let body_len = 1 + 4 + 4 + handle.len() + 8 + 4;
        self.write_buf.clear();
        self.write_buf.reserve(4 + body_len);
        self.write_buf.extend_from_slice(&(body_len as u32).to_be_bytes());
        self.write_buf.push(SSH_FXP_READ);
        self.write_buf.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut self.write_buf, handle);
        self.write_buf.extend_from_slice(&offset.to_be_bytes());
        self.write_buf.extend_from_slice(&len.to_be_bytes());
        self.write_buffered_packet(false).await?;
        Ok(id)
    }

    async fn recv_read_response(
        &mut self,
        expected_id: u32,
    ) -> Result<Option<(Vec<u8>, Range<usize>)>, String> {
        let reply = self.read_packet_for_id(expected_id).await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let _rid = rd.u32()?;
        match ptype {
            SSH_FXP_DATA => {
                let data_len = rd.u32()? as usize;
                let start = rd.pos;
                let end = start
                    .checked_add(data_len)
                    .filter(|&e| e <= reply.len())
                    .ok_or_else(|| "Truncated SFTP data packet".to_string())?;
                Ok(Some((reply, start..end)))
            }
            SSH_FXP_STATUS => {
                let code = rd.u32()?;
                if code == SSH_FX_EOF {
                    Ok(None)
                } else {
                    let msg = rd.string().unwrap_or_else(|_| format!("status {code}"));
                    Err(format!("SFTP read error ({code}): {msg}"))
                }
            }
            other => Err(format!("Unexpected SFTP read packet: {other}")),
        }
    }

    async fn send_write_request(
        &mut self,
        handle: &[u8],
        offset: u64,
        data: &[u8],
    ) -> Result<u32, String> {
        let id = self.take_id();
        let body_len = 1 + 4 + 4 + handle.len() + 8 + 4 + data.len();
        self.write_buf.clear();
        self.write_buf.reserve(4 + body_len);
        self.write_buf.extend_from_slice(&(body_len as u32).to_be_bytes());
        self.write_buf.push(SSH_FXP_WRITE);
        self.write_buf.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut self.write_buf, handle);
        self.write_buf.extend_from_slice(&offset.to_be_bytes());
        put_bytes(&mut self.write_buf, data);
        self.write_buffered_packet(false).await?;
        Ok(id)
    }

    async fn expect_ok_status(&mut self, id: u32, op_name: &str) -> Result<(), String> {
        let reply = self.read_packet_for_id(id).await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let _rid = rd.u32()?;
        if ptype == SSH_FXP_STATUS {
            let code = rd.u32()?;
            if code == SSH_FX_OK {
                return Ok(());
            }
            let msg = rd.string().unwrap_or_else(|_| format!("status {code}"));
            return Err(format!("SFTP {op_name} error ({code}): {msg}"));
        }
        Err(format!("Unexpected SFTP {op_name} packet: {ptype}"))
    }

    async fn stat_optional(&mut self, path: &str) -> Result<Option<SftpStat>, String> {
        self.stat_packet(SSH_FXP_STAT, path).await
    }

    #[allow(dead_code)]
    async fn lstat_optional(&mut self, path: &str) -> Result<Option<SftpStat>, String> {
        self.stat_packet(SSH_FXP_LSTAT, path).await
    }

    async fn stat_packet(&mut self, op: u8, path: &str) -> Result<Option<SftpStat>, String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(op);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet(&pkt).await?;

        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_ATTRS => {
                let attrs = rd.attrs()?;
                Ok(Some(SftpStat {
                    size: attrs.size,
                    permissions: attrs.permissions,
                    mtime: attrs.mtime,
                    is_dir: (attrs.permissions & 0o170000) == 0o040000,
                    is_symlink: (attrs.permissions & 0o170000) == 0o120000,
                }))
            }
            SSH_FXP_STATUS => {
                let code = rd.u32()?;
                if code == SSH_FX_NO_SUCH_FILE {
                    Ok(None)
                } else if code == SSH_FX_PERMISSION_DENIED {
                    Err("Permission denied".to_string())
                } else {
                    let msg = rd.string().unwrap_or_else(|_| format!("status {code}"));
                    Err(format!("SFTP stat error ({code}): {msg}"))
                }
            }
            other => Err(format!("Unexpected SFTP stat packet: {other}")),
        }
    }

    async fn setstat_permissions(&mut self, path: &str, permissions: u32) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_SETSTAT);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
        pkt.extend_from_slice(&permissions.to_be_bytes());
        self.write_packet(&pkt).await?;
        self.expect_ok_status(id, "chmod").await
    }

    async fn send_setstat_mtime_request(&mut self, path: &str, mtime: u64) -> Result<u32, String> {
        let mtime32 = mtime.min(u32::MAX as u64) as u32;
        let id = self.take_id();
        let mut pkt = Vec::with_capacity(24 + path.len());
        pkt.push(SSH_FXP_SETSTAT);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&SSH_FILEXFER_ATTR_ACMODTIME.to_be_bytes());
        pkt.extend_from_slice(&mtime32.to_be_bytes());
        pkt.extend_from_slice(&mtime32.to_be_bytes());
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn send_close_request(&mut self, handle: &[u8]) -> Result<u32, String> {
        let id = self.take_id();
        let mut pkt = Vec::with_capacity(9 + handle.len());
        pkt.push(SSH_FXP_CLOSE);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn recv_status_ignoring_app_err(
        &mut self,
        expected_id: u32,
        op_name: &str,
    ) -> Result<(), String> {
        let reply = self.read_packet_for_id(expected_id).await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let _rid = rd.u32()?;
        if ptype != SSH_FXP_STATUS {
            return Err(format!("Unexpected SFTP {op_name} packet: {ptype}"));
        }
        Ok(())
    }

    async fn mkdir(&mut self, path: &str) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_MKDIR);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&0u32.to_be_bytes()); // empty ATTRS
        self.write_packet(&pkt).await?;
        self.expect_ok_status(id, "mkdir").await
    }

    async fn rename_no_overwrite(
        &mut self,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), String> {
        if self.lstat_optional(new_path).await?.is_some() {
            let name = new_path.rsplit('/').next().unwrap_or(new_path);
            return Err(format!(
                "Cannot rename: \"{name}\" already exists at destination"
            ));
        }
        let id = self.take_id();
        let mut pkt = Vec::new();
        // Use standard SFTP v3 `SSH_FXP_RENAME` (never `posix-rename@openssh.com`) so user-initiated
        // renames refuse to overwrite an existing destination even under concurrent changes.
        pkt.push(SSH_FXP_RENAME);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, old_path);
        put_str(&mut pkt, new_path);
        self.write_packet(&pkt).await?;
        let res = self.expect_ok_status(id, "rename").await;
        if res.is_ok() {
            self.known_remote_dirs.clear();
        }
        res
    }

    async fn rename_file_same_dir(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        if self.supports_posix_rename {
            pkt.push(SSH_FXP_EXTENDED);
            pkt.extend_from_slice(&id.to_be_bytes());
            put_str(&mut pkt, "posix-rename@openssh.com");
            put_str(&mut pkt, old_path);
            put_str(&mut pkt, new_path);
        } else {
            pkt.push(SSH_FXP_RENAME);
            pkt.extend_from_slice(&id.to_be_bytes());
            put_str(&mut pkt, old_path);
            put_str(&mut pkt, new_path);
        }
        self.write_packet(&pkt).await?;
        self.expect_ok_status(id, "rename").await
    }

    /// Commit a staged `.fjord.part` file onto `target_path`.
    /// Uses `posix-rename@openssh.com` when advertised; falls back to SFTP v3 remove+rename only
    /// when the server lacks `posix-rename` (or returns `OP_UNSUPPORTED (8)`) and standard
    /// `SSH_FXP_RENAME` reports `SSH_FX_FAILURE (4)`. Never deletes `target_path` when
    /// `posix-rename` itself failed with status `(4)` (e.g. target is a directory or quota error).
    async fn commit_staged_overwrite(
        &mut self,
        part_path: &str,
        target_path: &str,
    ) -> Result<(), String> {
        let used_posix = self.supports_posix_rename;
        match self.rename_file_same_dir(part_path, target_path).await {
            Ok(()) => Ok(()),
            Err(err) if !is_transport_error(&err) && used_posix && err.contains("(8)") => {
                self.supports_posix_rename = false;
                match self.rename_file_same_dir(part_path, target_path).await {
                    Ok(()) => Ok(()),
                    Err(v3_err)
                        if !is_transport_error(&v3_err) && v3_err.contains("(4)") =>
                    {
                        if let Err(rm_err) = self.remove(target_path).await
                            && is_transport_error(&rm_err)
                        {
                            return Err(rm_err);
                        }
                        self.rename_file_same_dir(part_path, target_path).await
                    }
                    Err(v3_err) => Err(v3_err),
                }
            }
            Err(err) if !is_transport_error(&err) && !used_posix && err.contains("(4)") => {
                if let Err(rm_err) = self.remove(target_path).await
                    && is_transport_error(&rm_err)
                {
                    return Err(rm_err);
                }
                self.rename_file_same_dir(part_path, target_path).await
            }
            Err(err) => Err(err),
        }
    }

    async fn remove(&mut self, path: &str) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_REMOVE);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet(&pkt).await?;
        self.expect_ok_status(id, "remove").await
    }

    async fn rmdir(&mut self, path: &str) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_RMDIR);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        self.write_packet(&pkt).await?;
        let res = self.expect_ok_status(id, "rmdir").await;
        if res.is_ok() {
            self.known_remote_dirs.clear();
        }
        res
    }

    async fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_CLOSE);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        self.write_packet(&pkt).await?;
        self.recv_status_ignoring_app_err(id, "close").await
    }
}

fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    put_bytes(buf, s.as_bytes());
}

fn parse_status_error(rd: &mut PacketReader<'_>) -> String {
    let code = rd.u32().unwrap_or(0);
    let msg = rd.string().unwrap_or_else(|_| "SFTP error".to_string());
    format!("SFTP error ({code}): {msg}")
}

struct RawAttrs {
    size: u64,
    permissions: u32,
    mtime: Option<u64>,
}

struct PacketReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos.saturating_add(n) > self.data.len() {
            return Err("Truncated SFTP packet".to_string());
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.u32()? as usize;
        if len > MAX_SFTP_PACKET {
            return Err(format!("SFTP field exceeds maximum packet length: {len}"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> Result<String, String> {
        let b = self.bytes()?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn attrs(&mut self) -> Result<RawAttrs, String> {
        let flags = self.u32()?;
        let mut size = 0u64;
        let mut permissions = 0u32;
        let mut mtime = None;

        if flags & SSH_FILEXFER_ATTR_SIZE != 0 {
            size = self.u64()?;
        }
        if flags & SSH_FILEXFER_ATTR_UIDGID != 0 {
            let _uid = self.u32()?;
            let _gid = self.u32()?;
        }
        if flags & SSH_FILEXFER_ATTR_PERMISSIONS != 0 {
            permissions = self.u32()?;
        }
        if flags & SSH_FILEXFER_ATTR_ACMODTIME != 0 {
            let _atime = self.u32()?;
            mtime = Some(self.u32()? as u64);
        }
        if flags & SSH_FILEXFER_ATTR_EXTENDED != 0 {
            let ext_count = self.u32()?;
            if ext_count > MAX_ATTR_EXTENSIONS {
                return Err(format!("Too many SFTP attribute extensions: {ext_count}"));
            }
            for _ in 0..ext_count {
                let _k = self.bytes()?;
                let _v = self.bytes()?;
            }
        }
        Ok(RawAttrs {
            size,
            permissions,
            mtime,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_sftp_download_filenames_against_traversal() {
        assert_eq!(sanitize_download_name("/var/log/nginx/access.log").unwrap(), "access.log");
        assert_eq!(sanitize_download_name("..\\..\\evil.txt").unwrap(), "evil.txt");
        assert!(sanitize_download_name("..").is_err());
        assert!(sanitize_download_name(".").is_err());
        assert!(sanitize_download_name("").is_err());
        assert!(sanitize_download_name("bad\0name").is_err());
        assert!(sanitize_download_name("/tmp/CON.txt").is_err());
        assert!(sanitize_download_name("/tmp/NUL").is_err());
        assert!(sanitize_download_name("/tmp/evil\u{202e}txt.exe").is_err());
        assert!(sanitize_download_name("/tmp/bad\x1bname.txt").is_err());
        assert!(sanitize_download_name("D:evil.exe").is_err());
        assert!(sanitize_download_name("report.txt:hidden_ads").is_err());
        assert!(sanitize_download_name("CON .txt").is_err());
        assert!(sanitize_download_name(&"a".repeat(256)).is_err());
    }

    #[test]
    fn unique_private_download_does_not_clobber_or_follow_symlinks() {
        let dir = std::env::temp_dir().join(format!("fjord-sftp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let existing = dir.join("report.txt");
        std::fs::write(&existing, b"original").unwrap();

        let (_, chosen) = runtime()
            .block_on(create_unique_private_file(&dir, "report.txt"))
            .unwrap();
        assert_eq!(chosen.file_name().unwrap(), "report (1).txt");
        assert_eq!(std::fs::read(&existing).unwrap(), b"original");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_remote_entry_names_for_mkdir_and_rename() {
        assert_eq!(validate_remote_entry_name("logs-2026").unwrap(), "logs-2026");
        assert!(validate_remote_entry_name("").is_err());
        assert!(validate_remote_entry_name(".").is_err());
        assert!(validate_remote_entry_name("..").is_err());
        assert!(validate_remote_entry_name("a/b").is_err());
        assert!(validate_remote_entry_name(r"a\b").is_err());
        assert!(validate_remote_entry_name("bad\0name").is_err());
        assert!(validate_remote_entry_name("rtl\u{202e}txt").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_for_sftp_upload() {
        let dir = std::env::temp_dir().join(format!("fjord-sftp-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        std::fs::write(&real, b"hello").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(runtime().block_on(open_regular_file_nofollow(&real)).is_ok());
        assert!(runtime().block_on(open_regular_file_nofollow(&link)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_paths_permissions_and_timestamps_cleanly() {
        assert_eq!(join_remote_path("/", "etc"), "/etc");
        assert_eq!(join_remote_path("/home/forge/", ".ssh"), "/home/forge/.ssh");
        assert_eq!(join_remote_path(".", "foo"), "foo");
        assert_eq!(parent_remote_path("/"), "/");
        assert_eq!(parent_remote_path("/home"), "/");
        assert_eq!(parent_remote_path("/home/forge/app/"), "/home/forge");
        assert_eq!(format_unix_mode(0o100755), "rwxr-xr-x");
        assert_eq!(format_unix_mode(0o644), "rw-r--r--");
        assert_eq!(format_unix_timestamp(0), "1970-01-01 00:00");
        assert_eq!(format_unix_timestamp(1_766_318_400), "2025-12-21 12:00");
    }

    #[test]
    fn dropping_sftp_session_off_tokio_thread_never_panics() {
        let cfg = SshConfig::parse_target("test@127.0.0.1").unwrap();
        let session = SftpSession::new(cfg);
        let handle = std::thread::spawn(move || {
            drop(session);
        });
        handle.join().expect("dropping SftpSession outside Tokio runtime must not panic");
    }

    #[test]
    fn conflict_policies_evaluate_newer_and_size_differences_accurately() {
        // OverwriteIfNewer skips when destination is newer or equal, overwrites when source is newer.
        assert!(should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfNewer,
            Some(100),
            Some(1_000),
            100,
            Some(1_000),
        ));
        assert!(should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfNewer,
            Some(100),
            Some(900),
            100,
            Some(1_000),
        ));
        assert!(!should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfNewer,
            Some(100),
            Some(1_100),
            100,
            Some(1_000),
        ));

        // OverwriteIfDifferentSizeOrNewer overwrites if size differs even when timestamps are equal.
        assert!(!should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer,
            Some(200),
            Some(1_000),
            100,
            Some(1_000),
        ));
        assert!(should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer,
            Some(100),
            Some(1_000),
            100,
            Some(1_000),
        ));
        assert!(!should_skip_by_policy(
            TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer,
            Some(100),
            Some(1_200),
            100,
            Some(1_000),
        ));
    }

    #[test]
    fn sftp_workers_share_tab_session_password_and_clear_on_vault_lock() {
        let _guard = crate::ssh::AUTH_EPOCH_TEST_LOCK.lock();
        let cfg = SshConfig::parse_target("alice@127.0.0.1").unwrap();
        let browse = SftpSession::new(cfg.clone());
        let worker = browse.clone_for_worker();

        assert!(Arc::ptr_eq(&browse.inner.shared, &worker.inner.shared));

        browse
            .inner
            .shared
            .store_session_password(Zeroizing::new("s3cr3t-pass".to_string()));
        let effective = worker.inner.shared.effective_config(&cfg);
        match effective.auth {
            SshAuth::AgentOrPassword(pwd) => assert_eq!(pwd.as_str(), "s3cr3t-pass"),
            other => panic!("expected AgentOrPassword from shared session cache, got {other:?}"),
        }

        // Clearing pooled sessions (e.g., vault lock) invalidates RAM-cached session passwords.
        crate::ssh::clear_pooled_sessions();
        let after_lock = worker.inner.shared.effective_config(&cfg);
        assert!(matches!(after_lock.auth, SshAuth::Agent));
    }

    #[test]
    fn sftp_strips_initial_vault_password_and_purges_immediately_on_lock() {
        let _guard = crate::ssh::AUTH_EPOCH_TEST_LOCK.lock();
        let mut cfg = SshConfig::parse_target("alice@127.0.0.1").unwrap();
        cfg.auth = SshAuth::agent_or_password("vault-saved-password".to_string());

        let browse = SftpSession::new(cfg);
        // Long-lived config stored inside SftpSessionInner must never retain the plaintext password.
        assert!(matches!(browse.inner.config.auth, SshAuth::Agent));

        // While the vault remains unlocked (same epoch), effective_config still supplies it.
        let worker = browse.clone_for_worker();
        match worker.inner.shared.effective_config(&worker.inner.config).auth {
            SshAuth::AgentOrPassword(pwd) => assert_eq!(pwd.as_str(), "vault-saved-password"),
            other => panic!("expected AgentOrPassword before lock, got {other:?}"),
        }

        // Eager purge (vault lock) immediately zeroes the cached password in RAM.
        browse.purge_cached_credentials();
        assert!(matches!(
            worker.inner.shared.effective_config(&worker.inner.config).auth,
            SshAuth::Agent
        ));
    }

    #[test]
    fn classifies_sftp_transport_vs_application_errors() {
        assert!(is_transport_error("SFTP read timed out"));
        assert!(is_transport_error("SFTP write failed: Broken pipe"));
        assert!(is_transport_error("Truncated SFTP packet"));
        assert!(is_transport_error("Mismatched SFTP response ID"));
        assert!(is_transport_error("Timed out starting SFTP subsystem"));

        assert!(!is_transport_error("SFTP error (3): Permission denied"));
        assert!(!is_transport_error("SFTP error (2): No such file"));
        assert!(!is_transport_error("SFTP readdir error (3): Permission denied"));
        assert!(!is_transport_error("SFTP read error (3): Permission denied"));
        assert!(!is_transport_error("SFTP write error (4): Failure"));
        assert!(!is_transport_error("Transfer cancelled"));
        assert!(!is_transport_error("Refusing unsafe remote filename"));
    }

    #[test]
    fn resume_offset_refuses_destination_larger_than_source() {
        assert_eq!(
            evaluate_resume_offset(0, Some(1024)),
            ResumeDecision::ResumeFrom(0)
        );
        assert_eq!(
            evaluate_resume_offset(512, Some(1024)),
            ResumeDecision::ResumeFrom(512)
        );
        assert_eq!(
            evaluate_resume_offset(1024, Some(1024)),
            ResumeDecision::AlreadyComplete
        );
        assert_eq!(
            evaluate_resume_offset(0, Some(0)),
            ResumeDecision::AlreadyComplete
        );
        assert_eq!(
            evaluate_resume_offset(2048, Some(1024)),
            ResumeDecision::DestinationLarger
        );
        assert_eq!(
            evaluate_resume_offset(512, None),
            ResumeDecision::ResumeFrom(512)
        );
    }

    #[test]
    fn download_file_to_path_rejects_invalid_destinations_before_connecting() {
        let cfg = SshConfig::parse_target("alice@127.0.0.1").unwrap();
        let session = SftpSession::new(cfg);
        let cancel = Arc::new(AtomicBool::new(false));

        // Relative filename with no parent directory must fail immediately.
        let err = session
            .download_file_to_path_streaming(
                "/remote/report.xlsx".to_string(),
                PathBuf::from("report.xlsx"),
                TransferConflictPolicy::Overwrite,
                None,
                None,
                Arc::clone(&cancel),
                |_| {},
            )
            .unwrap_err();
        assert!(err.contains("Invalid download destination path"), "got: {err}");

        // Unsafe filename (e.g. Windows reserved device name) must be rejected before connecting.
        let err = session
            .download_file_to_path_streaming(
                "/remote/report.xlsx".to_string(),
                PathBuf::from("/tmp/CON.txt"),
                TransferConflictPolicy::Overwrite,
                None,
                None,
                cancel,
                |_| {},
            )
            .unwrap_err();
        assert!(err.to_lowercase().contains("reserved") || err.to_lowercase().contains("unsafe"), "got: {err}");
    }
}
