//! Pure-Rust SCP (`scp -t` / `scp -f`) file transfer protocol and POSIX shell directory-listing
//! fallback for SSH servers without an SFTP subsystem (e.g. Dropbear, embedded routers, minimal
//! containers).
//!
//! Hardened against classic SCP path-traversal / spoofed-filename vulnerabilities (CVE-2019-6111,
//! CVE-2018-20685): remote filenames are strictly validated against the requested basename, local
//! files are opened with `O_NOFOLLOW` on Unix, and downloads are staged atomically via
//! `.fjord.part` before rename.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use russh::client::Handle;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use zeroize::Zeroizing;

use crate::sftp::{
    SftpEntry, SftpListing, TransferConflictPolicy, TransferOutcome, TransferProgress,
};
use crate::ssh::{
    FjordClientHandler, SshConfig, open_sftp_session_channel, runtime, sanitize_terminal_text,
};

const SCP_OP_TIMEOUT: Duration = Duration::from_secs(30);
const SCP_CHUNK_BYTES: usize = 64 * 1024;
const MAX_SCP_HEADER_BYTES: usize = 8 * 1024;
const MAX_SCP_LIST_BYTES: usize = 4 * 1024 * 1024;

static SCP_PART_SEQ: AtomicU64 = AtomicU64::new(1);

/// Safely single-quote a remote path for POSIX `sh` / `scp` execution, rejecting NUL/newline bytes.
pub(crate) fn posix_shell_quote(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Remote path contains disallowed NUL or newline characters".to_string());
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Normalize a remote path for `scp` so a leading `-` can never be parsed as an option flag even
/// on older/embedded `scp` implementations that do not support `--`.
fn safe_scp_remote_arg(remote_path: &str) -> Result<String, String> {
    let trimmed = remote_path.trim();
    if trimmed.is_empty() {
        return Err("Remote SCP path cannot be empty".to_string());
    }
    let normalized = if trimmed.starts_with('-') {
        format!("./{trimmed}")
    } else {
        trimmed.to_string()
    };
    posix_shell_quote(&normalized)
}

/// Strictly validate a single SCP filename component (no path separators, traversal, or controls).
pub(crate) fn validate_scp_filename(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("Invalid SCP filename `{}`", sanitize_terminal_text(name)));
    }
    if name.contains('/') || name.contains('\\') || name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "Unsafe SCP filename rejected: `{}`",
            sanitize_terminal_text(name)
        ));
    }
    Ok(())
}

/// Extract and validate the expected basename from a POSIX remote path.
fn remote_basename(remote_path: &str) -> Result<String, String> {
    let trimmed = remote_path.trim().trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or("");
    validate_scp_filename(base)?;
    Ok(base.to_string())
}

/// Parse an SCP file header line `C<mode> <size> <filename>` (without trailing `\n`).
pub(crate) fn parse_scp_c_header(line: &str) -> Result<(u32, u64, String), String> {
    let rest = line
        .strip_prefix('C')
        .ok_or_else(|| format!("Unexpected SCP directive: {}", sanitize_terminal_text(line)))?;
    let (mode_str, after_mode) = rest
        .split_once(' ')
        .ok_or_else(|| "Malformed SCP header (missing size)".to_string())?;
    let (size_str, filename) = after_mode
        .split_once(' ')
        .ok_or_else(|| "Malformed SCP header (missing filename)".to_string())?;

    if mode_str.is_empty() || mode_str.len() > 4 || !mode_str.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return Err(format!(
            "Malformed SCP file mode: {}",
            sanitize_terminal_text(mode_str)
        ));
    }
    let mode = u32::from_str_radix(mode_str, 8)
        .map_err(|_| "Invalid octal mode in SCP header".to_string())?;
    let size = size_str
        .parse::<u64>()
        .map_err(|_| format!("Invalid SCP file size: {}", sanitize_terminal_text(size_str)))?;
    validate_scp_filename(filename)?;
    Ok((mode, size, filename.to_string()))
}

async fn read_bounded_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    loop {
        if buf.len() >= MAX_SCP_HEADER_BYTES {
            return Err("SCP protocol line exceeded safety limit".to_string());
        }
        let n = tokio::time::timeout(SCP_OP_TIMEOUT, reader.read(&mut b))
            .await
            .map_err(|_| "Timed out reading SCP protocol response".to_string())?
            .map_err(|err| format!("SCP I/O error: {err}"))?;
        if n == 0 {
            return Err("Remote SCP process closed stream unexpectedly".to_string());
        }
        if b[0] == b'\n' {
            break;
        }
        buf.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn read_scp_ack<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), String> {
    let code = tokio::time::timeout(SCP_OP_TIMEOUT, reader.read_u8())
        .await
        .map_err(|_| "Timed out waiting for SCP acknowledgement".to_string())?
        .map_err(|err| format!("SCP stream closed waiting for ACK: {err}"))?;
    match code {
        0x00 => Ok(()),
        0x01 | 0x02 => {
            let msg = read_bounded_line(reader).await.unwrap_or_default();
            let clean = sanitize_terminal_text(msg.trim());
            if clean.is_empty() {
                Err(format!("Remote SCP returned error status {code}"))
            } else {
                Err(format!("Remote SCP error: {clean}"))
            }
        }
        other => Err(format!("Unexpected SCP status byte 0x{other:02x}")),
    }
}

async fn send_scp_ok<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), String> {
    tokio::time::timeout(SCP_OP_TIMEOUT, async {
        writer.write_all(&[0x00]).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "Timed out writing SCP acknowledgement".to_string())?
    .map_err(|err| format!("Failed writing SCP ACK: {err}"))
}

fn unique_rename_local_dest(dest_dir: &Path, filename: &str) -> PathBuf {
    let base_path = dest_dir.join(filename);
    if !base_path.exists() {
        return base_path;
    }
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str());
    for n in 1..=9999u32 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let candidate = dest_dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dest_dir.join(format!(
        "{filename}.{}",
        SCP_PART_SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn open_local_read_nofollow(path: &Path) -> Result<(std::fs::File, u64, u32), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("Could not stat local file {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to upload symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("Could not open local file {}: {err}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("Could not inspect local file {}: {err}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err("Refusing non-regular local file for SCP upload".to_string());
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fmeta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let mode = 0o644u32;

    Ok((file, fmeta.len(), if mode == 0 { 0o644 } else { mode }))
}

fn create_local_part_file_nofollow(path: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|err| format!("Could not create SCP staging file {}: {err}", path.display()))
}

/// Upload a local regular file to `remote_path` via the SCP sink protocol (`scp -t`).
pub(crate) async fn scp_upload_file_async<F>(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    local_path: &Path,
    remote_path: &str,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(TransferOutcome, Option<Zeroizing<String>>), String>
where
    F: FnMut(TransferProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }
    let filename = remote_basename(remote_path)?;
    let (std_file, total_size, mode) = open_local_read_nofollow(local_path)?;
    let remote_arg = safe_scp_remote_arg(remote_path)?;

    let mut sink = |_bytes: &[u8]| {};
    let (acquired, channel, captured_password) =
        open_sftp_session_channel(config, shared_handle, &mut sink).await?;

    let result = async {
        let cmd = format!("scp -t {remote_arg}");
        tokio::time::timeout(SCP_OP_TIMEOUT, channel.exec(true, cmd.as_bytes()))
            .await
            .map_err(|_| "Timed out starting remote SCP upload".to_string())?
            .map_err(|err| format!("Remote SCP exec rejected: {err}"))?;

        let mut stream = channel.into_stream();
        read_scp_ack(&mut stream).await?;

        let header = format!("C{mode:04o} {total_size} {filename}\n");
        tokio::time::timeout(SCP_OP_TIMEOUT, async {
            stream.write_all(header.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| "Timed out sending SCP file header".to_string())?
        .map_err(|err| format!("Failed sending SCP header: {err}"))?;
        read_scp_ack(&mut stream).await?;

        let mut reader = BufReader::with_capacity(SCP_CHUNK_BYTES, tokio::fs::File::from_std(std_file));
        let mut buf = vec![0u8; SCP_CHUNK_BYTES];
        let mut transferred = 0u64;
        let started = Instant::now();

        while transferred < total_size {
            if cancel.load(Ordering::Acquire) {
                return Err("Transfer cancelled".to_string());
            }
            let remaining = (total_size - transferred).min(buf.len() as u64) as usize;
            let n = reader
                .read(&mut buf[..remaining])
                .await
                .map_err(|err| format!("Local read failed during SCP upload: {err}"))?;
            if n == 0 {
                return Err("Local file shrank during SCP upload".to_string());
            }
            tokio::time::timeout(SCP_OP_TIMEOUT, stream.write_all(&buf[..n]))
                .await
                .map_err(|_| "Timed out writing SCP file payload".to_string())?
                .map_err(|err| format!("SCP upload write failed: {err}"))?;
            transferred += n as u64;
            on_progress(TransferProgress {
                transferred,
                total: Some(total_size),
                session_transferred: transferred,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }

        send_scp_ok(&mut stream).await?;
        read_scp_ack(&mut stream).await?;
        let _ = stream.shutdown().await;

        Ok(TransferOutcome {
            bytes_transferred: transferred,
            dest_path: remote_path.to_string(),
            skipped: false,
            resumed_from: 0,
            retries: 0,
            skip_reason: None,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
    .await;

    if acquired.handle.is_closed() {
        acquired.mark_broken();
    }
    acquired.release().await;
    result.map(|outcome| (outcome, captured_password))
}

/// Download a remote file into `dest_dir` via the SCP source protocol (`scp -f`).
pub(crate) async fn scp_download_file_async<F>(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    remote_path: &str,
    dest_dir: &Path,
    policy: TransferConflictPolicy,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(TransferOutcome, Option<Zeroizing<String>>), String>
where
    F: FnMut(TransferProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err("Transfer cancelled".to_string());
    }
    let expected_name = remote_basename(remote_path)?;
    let final_dest = match policy {
        TransferConflictPolicy::Skip => {
            let candidate = dest_dir.join(&expected_name);
            if candidate.exists() {
                return Ok((
                    TransferOutcome {
                        bytes_transferred: 0,
                        dest_path: candidate.to_string_lossy().into_owned(),
                        skipped: true,
                        resumed_from: 0,
                        retries: 0,
                        skip_reason: Some("Destination file already exists".to_string()),
                        elapsed_ms: 0,
                    },
                    None,
                ));
            }
            candidate
        }
        TransferConflictPolicy::Rename => unique_rename_local_dest(dest_dir, &expected_name),
        _ => dest_dir.join(&expected_name),
    };
    if let Ok(meta) = std::fs::symlink_metadata(&final_dest)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to overwrite local symlink via SCP: {}",
            final_dest.display()
        ));
    }

    let remote_arg = safe_scp_remote_arg(remote_path)?;
    let mut sink = |_bytes: &[u8]| {};
    let (acquired, channel, captured_password) =
        open_sftp_session_channel(config, shared_handle, &mut sink).await?;

    let part_seq = SCP_PART_SEQ.fetch_add(1, Ordering::Relaxed);
    let part_path = dest_dir.join(format!(
        ".{expected_name}.{}.{part_seq}.fjord.part",
        std::process::id()
    ));

    let result = async {
        let cmd = format!("scp -f {remote_arg}");
        tokio::time::timeout(SCP_OP_TIMEOUT, channel.exec(true, cmd.as_bytes()))
            .await
            .map_err(|_| "Timed out starting remote SCP download".to_string())?
            .map_err(|err| format!("Remote SCP exec rejected: {err}"))?;

        let mut stream = channel.into_stream();
        send_scp_ok(&mut stream).await?;

        // Read optional `T<mtime> 0 <atime> 0` lines until `C<mode> <size> <filename>`.
        let (mode, total_size, server_name) = loop {
            let first = tokio::time::timeout(SCP_OP_TIMEOUT, stream.read_u8())
                .await
                .map_err(|_| "Timed out waiting for SCP file header".to_string())?
                .map_err(|err| format!("SCP stream closed before file header: {err}"))?;
            match first {
                0x01 | 0x02 => {
                    let msg = read_bounded_line(&mut stream).await.unwrap_or_default();
                    let clean = sanitize_terminal_text(msg.trim());
                    return Err(if clean.is_empty() {
                        format!("Remote SCP returned error status {first}")
                    } else {
                        format!("Remote SCP error: {clean}")
                    });
                }
                b'T' => {
                    let _ = read_bounded_line(&mut stream).await?;
                    send_scp_ok(&mut stream).await?;
                }
                b'C' => {
                    let rest = read_bounded_line(&mut stream).await?;
                    let full = format!("C{rest}");
                    break parse_scp_c_header(&full)?;
                }
                other => {
                    return Err(format!(
                        "Unexpected SCP protocol directive byte 0x{other:02x}"
                    ));
                }
            }
        };

        // CVE-2019-6111 guard: refuse any filename that does not match the requested basename.
        if server_name != expected_name {
            return Err(format!(
                "SCP server returned unexpected filename `{}` (expected `{}`)",
                sanitize_terminal_text(&server_name),
                sanitize_terminal_text(&expected_name)
            ));
        }

        let std_part = create_local_part_file_nofollow(&part_path)?;
        let mut writer = BufWriter::with_capacity(SCP_CHUNK_BYTES, tokio::fs::File::from_std(std_part));

        // Signal server to begin transmitting file bytes.
        send_scp_ok(&mut stream).await?;

        let mut buf = vec![0u8; SCP_CHUNK_BYTES];
        let mut transferred = 0u64;
        let started = Instant::now();

        while transferred < total_size {
            if cancel.load(Ordering::Acquire) {
                return Err("Transfer cancelled".to_string());
            }
            let want = (total_size - transferred).min(buf.len() as u64) as usize;
            let n = tokio::time::timeout(SCP_OP_TIMEOUT, stream.read(&mut buf[..want]))
                .await
                .map_err(|_| "Timed out reading SCP file payload".to_string())?
                .map_err(|err| format!("SCP download read failed: {err}"))?;
            if n == 0 {
                return Err("Remote SCP stream truncated before expected file size".to_string());
            }
            writer
                .write_all(&buf[..n])
                .await
                .map_err(|err| format!("Local write failed during SCP download: {err}"))?;
            transferred += n as u64;
            on_progress(TransferProgress {
                transferred,
                total: Some(total_size),
                session_transferred: transferred,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }

        writer
            .flush()
            .await
            .map_err(|err| format!("Failed flushing SCP staging file: {err}"))?;
        drop(writer);

        // Read server's trailing transfer status byte and send final ACK.
        read_scp_ack(&mut stream).await?;
        let _ = send_scp_ok(&mut stream).await;
        let _ = stream.shutdown().await;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = mode & 0o0777;
            if safe_mode != 0 {
                let _ = std::fs::set_permissions(&part_path, std::fs::Permissions::from_mode(safe_mode));
            }
        }
        #[cfg(not(unix))]
        let _ = mode;

        std::fs::rename(&part_path, &final_dest).map_err(|err| {
            format!(
                "Failed moving SCP staging file to {}: {err}",
                final_dest.display()
            )
        })?;

        Ok(TransferOutcome {
            bytes_transferred: transferred,
            dest_path: final_dest.to_string_lossy().into_owned(),
            skipped: false,
            resumed_from: 0,
            retries: 0,
            skip_reason: None,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
    .await;

    if result.is_err() {
        let _ = std::fs::remove_file(&part_path);
    }
    if acquired.handle.is_closed() {
        acquired.mark_broken();
    }
    acquired.release().await;
    result.map(|outcome| (outcome, captured_password))
}

/// Upload a local regular file via SCP (`scp -t`) synchronously.
pub fn scp_upload_file_blocking<F>(
    config: SshConfig,
    local_path: PathBuf,
    remote_path: String,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome, String>
where
    F: FnMut(TransferProgress),
{
    config.validate()?;
    runtime().block_on(async move {
        let (outcome, _) =
            scp_upload_file_async(&config, None, &local_path, &remote_path, &cancel, on_progress)
                .await?;
        Ok(outcome)
    })
}

/// Download a remote file via SCP (`scp -f`) synchronously.
pub fn scp_download_file_blocking<F>(
    config: SshConfig,
    remote_path: String,
    dest_dir: PathBuf,
    policy: TransferConflictPolicy,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome, String>
where
    F: FnMut(TransferProgress),
{
    config.validate()?;
    runtime().block_on(async move {
        let (outcome, _) = scp_download_file_async(
            &config,
            None,
            &remote_path,
            &dest_dir,
            policy,
            &cancel,
            on_progress,
        )
        .await?;
        Ok(outcome)
    })
}

fn parse_ls_mode_bits(mode_str: &str) -> (bool, bool, u32) {
    let bytes = mode_str.as_bytes();
    if bytes.len() < 10 {
        return (false, false, 0);
    }
    let is_dir = bytes[0] == b'd';
    let is_symlink = bytes[0] == b'l';
    let mut perm = 0u32;
    let map = [
        (1, b'r', 0o400),
        (2, b'w', 0o200),
        (3, b'x', 0o100),
        (3, b's', 0o4100),
        (3, b'S', 0o4000),
        (4, b'r', 0o040),
        (5, b'w', 0o020),
        (6, b'x', 0o010),
        (6, b's', 0o2010),
        (6, b'S', 0o2000),
        (7, b'r', 0o004),
        (8, b'w', 0o002),
        (9, b'x', 0o001),
        (9, b't', 0o1001),
        (9, b'T', 0o1000),
    ];
    for (idx, ch, bit) in map {
        if bytes[idx] == ch {
            perm |= bit;
        }
    }
    (is_dir, is_symlink, perm)
}

/// Parse standard POSIX / BusyBox / GNU `ls -la` output lines into [`SftpEntry`] items.
pub(crate) fn parse_ls_la_entries(listing: &str) -> Vec<SftpEntry> {
    let mut entries = Vec::new();
    for raw_line in listing.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with("total ") {
            continue;
        }
        // Standard `ls -la` has 8 whitespace-separated columns before the filename (which may
        // contain spaces): perms links owner group size month day time_or_year name...
        let mut parts = line.split_whitespace();
        let Some(mode_tok) = parts.next() else {
            continue;
        };
        if mode_tok.len() < 10
            || !matches!(
                mode_tok.as_bytes()[0],
                b'-' | b'd' | b'l' | b'c' | b'b' | b'p' | b's'
            )
        {
            continue;
        }
        let Some(_links) = parts.next() else { continue };
        let Some(_owner) = parts.next() else { continue };
        let Some(_group) = parts.next() else { continue };
        let Some(size_tok) = parts.next() else { continue };
        let Some(_month) = parts.next() else { continue };
        let Some(_day) = parts.next() else { continue };
        let Some(time_tok) = parts.next() else { continue };

        // Locate the filename slice preserving internal spaces.
        let time_end = (time_tok.as_ptr() as usize)
            .saturating_sub(line.as_ptr() as usize)
            .saturating_add(time_tok.len());
        let raw_name = line.get(time_end..).unwrap_or("").trim_start();
        if raw_name.is_empty() || raw_name == "." || raw_name == ".." {
            continue;
        }
        let (is_dir, is_symlink, permissions) = parse_ls_mode_bits(mode_tok);
        let name = if is_symlink {
            raw_name
                .split_once(" -> ")
                .map(|(n, _)| n)
                .unwrap_or(raw_name)
                .to_string()
        } else {
            raw_name.to_string()
        };
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let size = size_tok.parse::<u64>().unwrap_or(0);
        entries.push(SftpEntry {
            name,
            is_dir,
            is_symlink,
            size,
            permissions,
            mtime: None,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries
}

/// Fallback remote directory listing over SSH `exec` (`pwd && LC_ALL=C ls -la`) when SFTP is
/// unavailable on the remote host.
pub(crate) async fn scp_list_directory_async(
    config: &SshConfig,
    shared_handle: Option<&Arc<Handle<FjordClientHandler>>>,
    remote_path: &str,
) -> Result<(SftpListing, Option<Zeroizing<String>>), String> {
    let target_dir = if remote_path.trim().is_empty() {
        "."
    } else {
        remote_path.trim()
    };
    let quoted = posix_shell_quote(target_dir)?;

    let mut sink = |_bytes: &[u8]| {};
    let (acquired, mut channel, captured_password) =
        open_sftp_session_channel(config, shared_handle, &mut sink).await?;

    let result = async {
        let cmd = format!("sh -c 'cd -- \"$1\" && pwd && LC_ALL=C ls -la' -- {quoted}");
        tokio::time::timeout(SCP_OP_TIMEOUT, channel.exec(true, cmd.as_bytes()))
            .await
            .map_err(|_| "Timed out listing directory over SSH exec".to_string())?
            .map_err(|err| format!("Remote directory listing exec failed: {err}"))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status: Option<u32> = None;

        tokio::time::timeout(SCP_OP_TIMEOUT, async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } => {
                        if stdout.len() < MAX_SCP_LIST_BYTES {
                            let avail = MAX_SCP_LIST_BYTES - stdout.len();
                            stdout.extend_from_slice(&data[..data.len().min(avail)]);
                        }
                    }
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                        if stderr.len() < 4096 {
                            stderr.extend_from_slice(&data);
                        }
                    }
                    russh::ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                    }
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| "Timed out reading directory listing over SSH exec".to_string())?;
        let _ = channel.close().await;

        if let Some(code) = exit_status
            && code != 0
        {
            let err_str = sanitize_terminal_text(String::from_utf8_lossy(&stderr).trim());
            return Err(if err_str.is_empty() {
                format!("Remote directory listing failed (exit {code})")
            } else {
                format!("Remote directory listing failed: {err_str}")
            });
        }

        let text = String::from_utf8_lossy(&stdout);
        let mut lines = text.splitn(2, '\n');
        let canonical = lines
            .next()
            .map(|l| l.trim_end_matches('\r').trim())
            .filter(|l| !l.is_empty())
            .unwrap_or(target_dir)
            .to_string();
        let ls_body = lines.next().unwrap_or("");
        let entries = parse_ls_la_entries(ls_body);

        Ok(SftpListing {
            path: canonical,
            entries,
        })
    }
    .await;

    if acquired.handle.is_closed() {
        acquired.mark_broken();
    }
    acquired.release().await;
    result.map(|listing| (listing, captured_password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_posix_paths_and_rejects_control_chars() {
        assert_eq!(posix_shell_quote("/tmp/my file.txt").unwrap(), "'/tmp/my file.txt'");
        assert_eq!(
            posix_shell_quote("/tmp/it's here").unwrap(),
            "'/tmp/it'\\''s here'"
        );
        assert_eq!(safe_scp_remote_arg("-weird.txt").unwrap(), "'./-weird.txt'");
        assert!(posix_shell_quote("/tmp/bad\nline").is_err());
        assert!(posix_shell_quote("/tmp/bad\0nul").is_err());
    }

    #[test]
    fn parses_scp_c_header_and_blocks_cve_2019_6111_traversal() {
        let (mode, size, name) = parse_scp_c_header("C0644 12345 report final.pdf").unwrap();
        assert_eq!(mode, 0o644);
        assert_eq!(size, 12345);
        assert_eq!(name, "report final.pdf");

        // Reject traversal, nested paths, dot entries, and bad modes.
        assert!(parse_scp_c_header("C0644 10 ../evil.sh").is_err());
        assert!(parse_scp_c_header("C0644 10 sub/evil.sh").is_err());
        assert!(parse_scp_c_header("C0644 10 .").is_err());
        assert!(parse_scp_c_header("C0644 10 ..").is_err());
        assert!(parse_scp_c_header("C0999 10 badmode.txt").is_err());
        assert!(parse_scp_c_header("D0755 0 dir").is_err());
    }

    #[test]
    fn parses_posix_and_busybox_ls_la_output() {
        let sample = "\
total 24
drwxr-xr-x    3 probe    probe         4096 Dec 27 14:03 .
drwxr-xr-x    5 probe    probe         4096 Dec 27 14:00 ..
drwxr-xr-x    2 probe    probe         4096 Dec 27 14:03 sub dir
-rw-r--r--    1 probe    probe           21 Dec 27 14:03 seed file.txt
lrwxrwxrwx    1 probe    probe            8 Dec 27 14:03 link.txt -> seed.txt
";
        let entries = parse_ls_la_entries(sample);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "sub dir");
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].permissions, 0o755);

        assert_eq!(entries[1].name, "link.txt");
        assert!(entries[1].is_symlink);

        assert_eq!(entries[2].name, "seed file.txt");
        assert_eq!(entries[2].size, 21);
        assert_eq!(entries[2].permissions, 0o644);
    }
}
