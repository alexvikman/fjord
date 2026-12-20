//! Native Rust SFTP v3 client over `russh` channels.
//!
//! Uses Fjord's existing `russh` + 1Password SSH agent authentication with zero external SFTP crates.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::Mutex as AsyncMutex;

use crate::ssh::{
    AcquiredSession, SshConfig, is_bidi_override, open_pooled_session_channel, runtime,
    sanitize_terminal_text,
};

// SFTP v3 packet types (draft-ietf-secsh-filexfer-02).
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;

const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;

const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

const MAX_SFTP_PACKET: usize = 4 * 1024 * 1024;
const CHUNK_SIZE: usize = 32 * 1024;
const SFTP_PIPELINE_DEPTH: usize = 32;
const LOCAL_IO_BUF_BYTES: usize = 256 * 1024;
const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ATTR_EXTENSIONS: u32 = 256;

/// A single directory entry returned by SFTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: u32,
}

impl SftpEntry {
    /// Sanitized display name with control characters and Bidi overrides stripped.
    pub fn display_name(&self) -> String {
        sanitize_terminal_text(&self.name)
    }

    pub fn formatted_size(&self) -> String {
        if self.is_dir {
            return "DIR".to_string();
        }
        const KB: u64 = 1024;
        const MB: u64 = KB * 1024;
        const GB: u64 = MB * 1024;
        if self.size >= GB {
            format!("{:.1} GB", self.size as f64 / GB as f64)
        } else if self.size >= MB {
            format!("{:.1} MB", self.size as f64 / MB as f64)
        } else if self.size >= KB {
            format!("{:.1} KB", self.size as f64 / KB as f64)
        } else {
            format!("{} B", self.size)
        }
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

struct SftpSessionInner {
    config: SshConfig,
    client: AsyncMutex<Option<SftpClient>>,
}

impl SftpSession {
    pub fn new(config: SshConfig) -> Self {
        Self {
            inner: Arc::new(SftpSessionInner {
                config,
                client: AsyncMutex::new(None),
            }),
        }
    }

    async fn ensure_client<'a>(
        &self,
        slot: &'a mut Option<SftpClient>,
    ) -> Result<&'a mut SftpClient, String> {
        let stale = slot.as_ref().is_some_and(|c| c.is_closed());
        if stale
            && let Some(old) = slot.take()
        {
            old.acquired.mark_broken();
        }
        if slot.is_none() {
            *slot = Some(open_sftp(&self.inner.config).await?);
        }
        Ok(slot.as_mut().expect("SFTP client initialized"))
    }

    pub fn list_directory_blocking(&self, remote_path: String) -> Result<SftpListing, String> {
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let had_existing = slot.is_some();
            let client = this.ensure_client(&mut slot).await?;
            match list_directory_with_client(client, &remote_path).await {
                Ok(listing) => Ok(listing),
                Err(err) if had_existing && is_transport_error(&err) => {
                    if let Some(old) = slot.take()
                        && old.is_closed()
                    {
                        old.acquired.mark_broken();
                    }
                    let fresh = this.ensure_client(&mut slot).await?;
                    list_directory_with_client(fresh, &remote_path).await
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        slot.take();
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
                slot.take();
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
                        slot.take();
                    }
                    return Err(err);
                }
                uploaded += 1;
            }
            let listing = match list_directory_with_client(client, &list_dir).await {
                Ok(l) => l,
                Err(err) => {
                    if is_transport_error(&err) {
                        slot.take();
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
                    slot.take();
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                slot.take();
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
            if let Err(err) = client.rename(&old_path, &new_path).await {
                if is_transport_error(&err) {
                    slot.take();
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                slot.take();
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
        let this = self.clone();
        runtime().block_on(async move {
            let mut slot = this.inner.client.lock().await;
            let client = this.ensure_client(&mut slot).await?;
            let op_res = if is_dir {
                client.rmdir(&target).await
            } else {
                client.remove(&target).await
            };
            if let Err(err) = op_res {
                if is_transport_error(&err) {
                    slot.take();
                }
                return Err(err);
            }
            let res = list_directory_with_client(client, &list_dir).await;
            if let Err(ref err) = res
                && is_transport_error(err)
            {
                slot.take();
            }
            res
        })
    }
}

fn is_transport_error(err: &str) -> bool {
    err.starts_with("SFTP write")
        || err.starts_with("SFTP read")
        || err.starts_with("SFTP flush")
        || err.starts_with("SFTP body read")
        || err.starts_with("Mismatched SFTP")
        || err.starts_with("Unexpected SFTP")
        || err.starts_with("Invalid SFTP packet")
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
        client.rename(&old_path, &new_path).await?;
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

async fn open_sftp(config: &SshConfig) -> Result<SftpClient, String> {
    let mut sink = |_bytes: &[u8]| {};
    let (acquired, channel) = open_pooled_session_channel(config, &mut sink).await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, channel.request_subsystem(true, "sftp"))
        .await
        .map_err(|_| "Timed out starting SFTP subsystem".to_string())?
        .map_err(|e| format!("Failed to start SFTP subsystem: {e}"))?;

    let mut client = SftpClient {
        acquired,
        stream: channel.into_stream(),
        write_buf: Vec::with_capacity(CHUNK_SIZE + 64),
        next_id: 1,
    };

    // Send SSH_FXP_INIT (version 3).
    let mut init = Vec::with_capacity(5);
    init.push(SSH_FXP_INIT);
    init.extend_from_slice(&3u32.to_be_bytes());
    client.write_packet(&init).await?;

    let reply = client.read_packet().await?;
    if reply.first() != Some(&SSH_FXP_VERSION) {
        return Err("Unexpected SFTP server handshake response".to_string());
    }
    Ok(client)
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

    entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase()));

    Ok(SftpListing {
        path: canonical,
        entries,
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

async fn download_file_with_client(
    client: &mut SftpClient,
    remote_path: &str,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let safe_name = sanitize_download_name(remote_path)?;
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Could not create download directory: {e}"))?;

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
                Some(bytes) if !bytes.is_empty() => {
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
                            .write_all(&bytes)
                            .await
                            .map_err(|e| format!("SFTP transport error: local write failed: {e}"))?;
                        written_offset = new_total;

                        // If a server returned a short chunk mid-file, drain remaining in-flight
                        // replies and resume cleanly from `written_offset` so no gap can occur.
                        if bytes.len() < CHUNK_SIZE && !in_flight.is_empty() {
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
    client.rename(old_path, new_path).await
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
    stream: russh::ChannelStream<russh::client::Msg>,
    write_buf: Vec<u8>,
    next_id: u32,
}

impl SftpClient {
    fn is_closed(&self) -> bool {
        self.acquired.handle.is_closed()
    }

    fn take_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn write_packet_raw(&mut self, payload: &[u8], flush: bool) -> Result<(), String> {
        let len = payload.len() as u32;
        self.write_buf.clear();
        self.write_buf.reserve(4 + payload.len());
        self.write_buf.extend_from_slice(&len.to_be_bytes());
        self.write_buf.extend_from_slice(payload);

        tokio::time::timeout(SFTP_OP_TIMEOUT, async {
            self.stream
                .write_all(&self.write_buf)
                .await
                .map_err(|e| format!("SFTP write failed: {e}"))?;
            if flush {
                self.stream
                    .flush()
                    .await
                    .map_err(|e| format!("SFTP flush failed: {e}"))?;
            }
            Ok(())
        })
        .await
        .map_err(|_| "SFTP write timed out".to_string())?
    }

    async fn write_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        self.write_packet_raw(payload, true).await
    }

    async fn flush_stream(&mut self) -> Result<(), String> {
        tokio::time::timeout(SFTP_OP_TIMEOUT, self.stream.flush())
            .await
            .map_err(|_| "SFTP flush timed out".to_string())?
            .map_err(|e| format!("SFTP flush failed: {e}"))
    }

    async fn read_packet(&mut self) -> Result<Vec<u8>, String> {
        tokio::time::timeout(SFTP_OP_TIMEOUT, async {
            let mut len_buf = [0u8; 4];
            self.stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SFTP read failed: {e}"))?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_SFTP_PACKET {
                return Err(format!("Invalid SFTP packet size: {len}"));
            }
            let mut payload = vec![0u8; len];
            self.stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("SFTP body read failed: {e}"))?;
            Ok(payload)
        })
        .await
        .map_err(|_| "SFTP read timed out".to_string())?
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
                    let (size, permissions) = rd.attrs()?;
                    if name.len() > MAX_ENTRY_NAME_BYTES {
                        return Err("SFTP server returned excessively long filename".to_string());
                    }
                    let is_dir = (permissions & 0o170000) == 0o040000
                        || longname.starts_with('d');
                    out.push(SftpEntry {
                        name,
                        is_dir,
                        size,
                        permissions,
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

    async fn open_file(&mut self, path: &str, pflags: u32) -> Result<Vec<u8>, String> {
        if path.contains('\0') {
            return Err("Refusing SFTP path containing NUL byte".to_string());
        }
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_OPEN);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, path);
        pkt.extend_from_slice(&pflags.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // empty ATTRS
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
        let mut pkt = Vec::with_capacity(24 + handle.len());
        pkt.push(SSH_FXP_READ);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        pkt.extend_from_slice(&offset.to_be_bytes());
        pkt.extend_from_slice(&len.to_be_bytes());
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn recv_read_response(&mut self, expected_id: u32) -> Result<Option<Vec<u8>>, String> {
        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != expected_id {
            return Err("Mismatched SFTP response ID".to_string());
        }
        match ptype {
            SSH_FXP_DATA => Ok(Some(rd.bytes()?)),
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
        let mut pkt = Vec::with_capacity(24 + handle.len() + data.len());
        pkt.push(SSH_FXP_WRITE);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        pkt.extend_from_slice(&offset.to_be_bytes());
        put_bytes(&mut pkt, data);
        self.write_packet_raw(&pkt, false).await?;
        Ok(id)
    }

    async fn expect_ok_status(&mut self, id: u32, op_name: &str) -> Result<(), String> {
        let reply = self.read_packet().await?;
        let mut rd = PacketReader::new(&reply);
        let ptype = rd.u8()?;
        let rid = rd.u32()?;
        if rid != id {
            return Err("Mismatched SFTP response ID".to_string());
        }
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

    async fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_RENAME);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_str(&mut pkt, old_path);
        put_str(&mut pkt, new_path);
        self.write_packet(&pkt).await?;
        self.expect_ok_status(id, "rename").await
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
        self.expect_ok_status(id, "rmdir").await
    }

    async fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        let id = self.take_id();
        let mut pkt = Vec::new();
        pkt.push(SSH_FXP_CLOSE);
        pkt.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut pkt, handle);
        self.write_packet(&pkt).await?;
        let _ = self.read_packet().await;
        Ok(())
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

struct PacketReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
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

    fn attrs(&mut self) -> Result<(u64, u32), String> {
        let flags = self.u32()?;
        let mut size = 0u64;
        let mut permissions = 0u32;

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
            let _mtime = self.u32()?;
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
        Ok((size, permissions))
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
}
