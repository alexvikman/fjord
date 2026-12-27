//! Hardened OpenSSH `known_hosts` verification, `@cert-authority`, `@revoked`,
//! hashed `|1|...` host matching, and safe `known_hosts` persistence.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey, parse_public_key_base64};

const MAX_KNOWN_HOSTS_BYTES: u64 = 4 * 1024 * 1024;

static KNOWN_HOSTS_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn write_lock() -> &'static Mutex<()> {
    KNOWN_HOSTS_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Result of checking a server-presented OpenSSH host certificate against `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertCheckOutcome {
    /// Certificate was signed by a trusted `@cert-authority`, valid at `now`, and matches the host.
    TrustedCa { ca_fingerprint: String },
    /// Either the certificate's public key or its signing CA is listed under `@revoked`.
    Revoked { line: usize },
    /// A matching `@cert-authority` exists (or cert itself is malformed/invalid), and verification failed.
    Invalid(String),
    /// No `@cert-authority` entry in `known_hosts` matches this host/port.
    NoMatchingCa,
}

/// Result of checking a plain server host key against `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownHostCheck {
    /// Exact key match found for `(host, port)`.
    Matched,
    /// No entry exists for `(host, port)`.
    Unknown,
    /// Key is explicitly listed under `@revoked` for `(host, port)`.
    Revoked { line: usize },
    /// At least one key is already pinned for `(host, port)` and none match the presented key
    /// (covers both same-algorithm changes and cross-algorithm MITM downgrades).
    KeyChanged { line: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Plain,
    CertAuthority,
    Revoked,
}

#[derive(Debug, Clone)]
struct KnownHostEntry {
    line: usize,
    kind: EntryKind,
    patterns: String,
    key: PublicKey,
}

/// Human-readable summary of a single entry in `~/.ssh/known_hosts` for Settings inspection/removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostSummary {
    /// 1-based line number in `known_hosts`.
    pub line: usize,
    pub pattern: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub is_cert_authority: bool,
    pub is_revoked: bool,
}

/// List parsed host-key entries in the default `~/.ssh/known_hosts` file (returns empty if missing).
pub fn list_known_hosts() -> Result<Vec<KnownHostSummary>, String> {
    let Some(path) = default_known_hosts_path() else {
        return Ok(Vec::new());
    };
    list_known_hosts_in(&path)
}

/// List parsed host-key entries in `path` (returns empty if `path` does not exist).
pub fn list_known_hosts_in(path: &Path) -> Result<Vec<KnownHostSummary>, String> {
    match load_known_hosts_entries(path) {
        Ok(entries) => Ok(entries
            .into_iter()
            .map(|e| KnownHostSummary {
                line: e.line,
                pattern: e.patterns,
                algorithm: e.key.algorithm().to_string(),
                fingerprint: e.key.fingerprint(HashAlg::Sha256).to_string(),
                is_cert_authority: e.kind == EntryKind::CertAuthority,
                is_revoked: e.kind == EntryKind::Revoked,
            })
            .collect()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("Could not read known_hosts: {err}")),
    }
}

/// Atomically remove a single 1-based line from the default `~/.ssh/known_hosts` file.
pub fn remove_known_host_line(target_line: usize) -> Result<(), String> {
    let Some(path) = default_known_hosts_path() else {
        return Err("Could not determine home directory for known_hosts".to_string());
    };
    remove_known_host_line_in(&path, target_line)
}

/// Atomically remove a single 1-based line from `path`, refusing symlinks and preserving `0o600`.
pub fn remove_known_host_line_in(path: &Path, target_line: usize) -> Result<(), String> {
    if target_line == 0 {
        return Err("Invalid known_hosts line number 0".to_string());
    }
    let _guard = write_lock().lock();
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("Could not stat known_hosts: {err}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing to modify symlink or non-regular known_hosts file".to_string());
    }
    if meta.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err("known_hosts exceeds 4 MiB safety limit".to_string());
    }
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("Could not read known_hosts: {err}"))?;
    let mut out = String::with_capacity(content.len());
    let mut removed = false;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line_no == target_line {
            removed = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !removed {
        return Err(format!("Line {target_line} not found in known_hosts"));
    }

    let parent = path
        .parent()
        .ok_or_else(|| "known_hosts has no parent directory".to_string())?;
    let tmp_path = parent.join(format!(".known_hosts.fjord.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|err| format!("Could not create temp known_hosts: {err}"))?;
    if let Err(err) = tmp.write_all(out.as_bytes()).and_then(|_| tmp.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed writing updated known_hosts: {err}"));
    }
    drop(tmp);
    std::fs::rename(&tmp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("Failed replacing known_hosts: {err}")
    })
}

/// Default path to the user's OpenSSH `known_hosts` file (`~/.ssh/known_hosts`).
pub fn default_known_hosts_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or(home);
    home.map(|dir| dir.join(".ssh").join("known_hosts"))
}

/// Returns `true` if `~/.ssh/known_hosts` contains at least one `@cert-authority` matching `(host, port)`.
pub fn has_cert_authority_for_host(host: &str, port: u16) -> bool {
    let Some(path) = default_known_hosts_path() else {
        return false;
    };
    has_cert_authority_for_host_in_path(host, port, &path)
}

pub fn has_cert_authority_for_host_in_path(host: &str, port: u16, path: &Path) -> bool {
    let Ok(entries) = load_known_hosts_entries(path) else {
        return false;
    };
    entries
        .iter()
        .any(|e| e.kind == EntryKind::CertAuthority && match_host_patterns(host, port, &e.patterns))
}

/// Return known host key algorithms already recorded for `(host, port)` in `~/.ssh/known_hosts`
/// so KEX can prioritize matching key algorithms and avoid spurious algorithm mismatches.
pub fn known_algorithms_for_host(host: &str, port: u16) -> Vec<Algorithm> {
    let Some(path) = default_known_hosts_path() else {
        return Vec::new();
    };
    known_algorithms_for_host_in_path(host, port, &path)
}

pub fn known_algorithms_for_host_in_path(host: &str, port: u16, path: &Path) -> Vec<Algorithm> {
    let Ok(entries) = load_known_hosts_entries(path) else {
        return Vec::new();
    };
    let mut algs = Vec::new();
    for e in entries {
        if e.kind == EntryKind::Plain && match_host_patterns(host, port, &e.patterns) {
            let alg = e.key.algorithm();
            if !algs.contains(&alg) {
                algs.push(alg);
            }
        }
    }
    algs
}

/// Returns `Ok(Some(line))` if `key` is explicitly `@revoked` for `(host, port)` in `~/.ssh/known_hosts`,
/// `Ok(None)` if not revoked or `known_hosts` does not exist, or `Err` on I/O/symlink errors (fail closed).
pub fn check_revoked(host: &str, port: u16, key: &PublicKey) -> io::Result<Option<usize>> {
    let Some(path) = default_known_hosts_path() else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine home directory for known_hosts",
        ));
    };
    check_revoked_in_path(host, port, key, &path)
}

pub fn check_revoked_in_path(
    host: &str,
    port: u16,
    key: &PublicKey,
    path: &Path,
) -> io::Result<Option<usize>> {
    let entries = match load_known_hosts_entries(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    for entry in entries {
        if entry.kind == EntryKind::Revoked
            && match_host_patterns(host, port, &entry.patterns)
            && entry.key.key_data() == key.key_data()
        {
            return Ok(Some(entry.line));
        }
    }
    Ok(None)
}

/// Verify a plain server host key against `~/.ssh/known_hosts`.
///
/// Enforces `@revoked`, case-insensitive host matching, hashed `|1|...` hostnames,
/// `[host]:22` syntax, and algorithm-switching detection (`KeyChanged` whenever any key is
/// already recorded for `(host, port)` and none match the presented key).
pub fn check_known_host_key(
    host: &str,
    port: u16,
    key: &PublicKey,
) -> io::Result<KnownHostCheck> {
    let Some(path) = default_known_hosts_path() else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine home directory for known_hosts",
        ));
    };
    check_known_host_key_in_path(host, port, key, &path)
}

pub fn check_known_host_key_in_path(
    host: &str,
    port: u16,
    key: &PublicKey,
    path: &Path,
) -> io::Result<KnownHostCheck> {
    let entries = match load_known_hosts_entries(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(KnownHostCheck::Unknown),
        Err(err) => return Err(err),
    };
    Ok(check_entries_for_host(host, port, key, &entries))
}

fn check_entries_for_host(
    host: &str,
    port: u16,
    key: &PublicKey,
    entries: &[KnownHostEntry],
) -> KnownHostCheck {
    for entry in entries {
        if entry.kind == EntryKind::Revoked
            && match_host_patterns(host, port, &entry.patterns)
            && entry.key.key_data() == key.key_data()
        {
            return KnownHostCheck::Revoked { line: entry.line };
        }
    }

    let mut first_mismatch_line: Option<usize> = None;
    for entry in entries {
        if entry.kind == EntryKind::Plain && match_host_patterns(host, port, &entry.patterns) {
            if entry.key.key_data() == key.key_data() {
                return KnownHostCheck::Matched;
            }
            if first_mismatch_line.is_none() {
                first_mismatch_line = Some(entry.line);
            }
        }
    }

    match first_mismatch_line {
        Some(line) => KnownHostCheck::KeyChanged { line },
        None => KnownHostCheck::Unknown,
    }
}

/// Persist a newly trusted host key to `~/.ssh/known_hosts` with restrictive permissions (`0o700`/`0o600`),
/// symlink refusal (`O_NOFOLLOW`), lowercased hostname formatting, and serialized locking.
pub fn learn_known_hosts_safe(host: &str, port: u16, key: &PublicKey) -> io::Result<()> {
    let Some(path) = default_known_hosts_path() else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine home directory for known_hosts",
        ));
    };
    learn_known_hosts_in_path(host, port, key, &path)
}

pub fn learn_known_hosts_in_path(
    host: &str,
    port: u16,
    key: &PublicKey,
    path: &Path,
) -> io::Result<()> {
    crate::ssh::validate_ssh_host(host)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing port 0 in known_hosts",
        ));
    }

    let _guard = write_lock().lock();

    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "refusing symlinked ~/.ssh directory",
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
                Err(err) => return Err(err),
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent)?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlinked or non-regular known_hosts file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing non-regular known_hosts target",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o022) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing group/world-writable known_hosts file",
            ));
        }
        if let Ok(uid) = crate::agent::current_user_uid()
            && meta.uid() != uid
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing known_hosts file owned by another user",
            ));
        }
    }

    // Re-verify directly against the opened file descriptor (eliminating path TOCTOU):
    // deduplicate identical keys, and fail closed if a conflicting key or @revoked entry
    // appeared during the interactive TOFU confirmation window.
    {
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))?;
        let entries = parse_known_hosts_from_reader(BufReader::new(&file))?;
        match check_entries_for_host(host, port, key, &entries) {
            KnownHostCheck::Matched => return Ok(()),
            KnownHostCheck::KeyChanged { line } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "conflicting host key already recorded in known_hosts:{line}; refusing TOFU append"
                    ),
                ));
            }
            KnownHostCheck::Revoked { line } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "host key is marked @revoked in known_hosts:{line}; refusing TOFU append"
                    ),
                ));
            }
            KnownHostCheck::Unknown => {}
        }
    }

    // If the existing file is non-empty and lacks a trailing newline, insert one first so we
    // never concatenate onto (and corrupt) the previous host's key line.
    let needs_leading_newline = if meta.len() > 0 {
        use std::io::{Read, Seek, SeekFrom};
        let mut last_byte = [0u8; 1];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last_byte)?;
        last_byte[0] != b'\n'
    } else {
        false
    };

    let host_entry = if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{port}", host.to_ascii_lowercase())
    };
    let pubkey_str = key
        .to_openssh()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if needs_leading_newline {
        writeln!(file, "\n{host_entry} {pubkey_str}")?;
    } else {
        writeln!(file, "{host_entry} {pubkey_str}")?;
    }
    file.sync_all()?;
    Ok(())
}

fn is_allowed_ca_signature_algorithm(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa { .. }
            | Algorithm::Rsa {
                hash: Some(HashAlg::Sha256 | HashAlg::Sha512)
            }
    )
}

/// Validate a server-presented OpenSSH host certificate against `~/.ssh/known_hosts`.
pub fn verify_server_certificate(host: &str, port: u16, cert: &Certificate) -> CertCheckOutcome {
    let Some(path) = default_known_hosts_path() else {
        return CertCheckOutcome::NoMatchingCa;
    };
    let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return CertCheckOutcome::Invalid("system clock is before UNIX epoch".to_string());
    };
    let now = dur.as_secs();
    if now == 0 {
        return CertCheckOutcome::Invalid("system clock is invalid (UNIX epoch 0)".to_string());
    }
    verify_server_certificate_in_path(host, port, cert, now, &path)
}

pub fn verify_server_certificate_in_path(
    host: &str,
    port: u16,
    cert: &Certificate,
    now_unix: u64,
    path: &Path,
) -> CertCheckOutcome {
    let entries = match load_known_hosts_entries(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return CertCheckOutcome::NoMatchingCa;
        }
        Err(err) => {
            return CertCheckOutcome::Invalid(format!("failed to read known_hosts: {err}"));
        }
    };

    // 1. Honor `@revoked` for both the host key inside the cert and the signing CA key.
    let cert_pubkey = PublicKey::from(cert.public_key().clone());
    let ca_pubkey = PublicKey::from(cert.signature_key().clone());
    for entry in &entries {
        if entry.kind == EntryKind::Revoked
            && match_host_patterns(host, port, &entry.patterns)
            && (entry.key.key_data() == cert_pubkey.key_data()
                || entry.key.key_data() == ca_pubkey.key_data())
        {
            return CertCheckOutcome::Revoked { line: entry.line };
        }
    }

    // 2. Collect trusted `@cert-authority` fingerprints matching `(host, port)`.
    let ca_fps: Vec<_> = entries
        .iter()
        .filter(|e| {
            e.kind == EntryKind::CertAuthority && match_host_patterns(host, port, &e.patterns)
        })
        .map(|e| e.key.fingerprint(HashAlg::Sha256))
        .collect();

    if ca_fps.is_empty() {
        return CertCheckOutcome::NoMatchingCa;
    }

    // 3. Require a Host certificate (never accept a User cert for a server).
    if cert.cert_type() != CertType::Host {
        return CertCheckOutcome::Invalid(format!(
            "server presented non-host certificate type ({:?})",
            cert.cert_type()
        ));
    }

    // 4. Reject any unrecognized critical options per OpenSSH PROTOCOL.certkeys §2.2.
    if !cert.critical_options().is_empty() {
        return CertCheckOutcome::Invalid(
            "host certificate contains unsupported critical options".to_string(),
        );
    }

    // 5. Enforce hardened CA signature algorithms (reject legacy SHA-1 `ssh-rsa` / DSA).
    let sig_alg = cert.signature().algorithm();
    if !is_allowed_ca_signature_algorithm(&sig_alg) {
        return CertCheckOutcome::Invalid(format!(
            "host certificate uses disallowed CA signature algorithm `{sig_alg}`"
        ));
    }

    // 6. Verify host principal matches (empty valid_principals = wildcard cert in OpenSSH).
    let principals = cert.valid_principals();
    if !principals.is_empty()
        && !principals
            .iter()
            .any(|p| p.eq_ignore_ascii_case(host))
    {
        return CertCheckOutcome::Invalid(format!(
            "host certificate principals do not include `{host}`"
        ));
    }

    // 7. Cryptographically verify CA signature, trusted CA fingerprint, and validity window.
    if let Err(err) = cert.validate_at(now_unix, ca_fps.iter()) {
        return CertCheckOutcome::Invalid(format!("host certificate validation failed: {err}"));
    }

    CertCheckOutcome::TrustedCa {
        ca_fingerprint: ca_pubkey.fingerprint(HashAlg::Sha256).to_string(),
    }
}

fn open_known_hosts_readonly(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent()
        && let Ok(pmeta) = std::fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlinked or non-directory known_hosts parent",
        ));
    }
    let lmeta = std::fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlinked or non-regular known_hosts file",
        ));
    }
    if lmeta.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "known_hosts exceeds 4 MiB safety limit",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "known_hosts changed or exceeds safety limit",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "known_hosts changed during open",
            ));
        }
        if (fmeta.mode() & 0o022) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing group/world-writable known_hosts file",
            ));
        }
        if let Ok(uid) = crate::agent::current_user_uid()
            && fmeta.uid() != uid
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing known_hosts file owned by another user",
            ));
        }
    }
    Ok(file)
}

fn load_known_hosts_entries(path: &Path) -> io::Result<Vec<KnownHostEntry>> {
    let file = open_known_hosts_readonly(path)?;
    parse_known_hosts_from_reader(BufReader::new(file))
}

fn parse_known_hosts_from_reader<R: BufRead>(mut reader: R) -> io::Result<Vec<KnownHostEntry>> {
    let mut out = Vec::new();
    let mut raw_line = Vec::new();
    let mut total_read: u64 = 0;
    let mut line_no: usize = 0;

    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_KNOWN_HOSTS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "known_hosts exceeds 4 MiB safety limit",
            ));
        }
        line_no += 1;

        // Decode lossily so a single non-UTF-8 byte in a comment can never disable `@revoked`
        // or host-key verification on subsequent lines.
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let (kind, patterns) = match first {
            "@cert-authority" => {
                let Some(p) = parts.next() else { continue };
                (EntryKind::CertAuthority, p)
            }
            "@revoked" => {
                let Some(p) = parts.next() else { continue };
                (EntryKind::Revoked, p)
            }
            other if other.starts_with('@') => continue,
            plain => (EntryKind::Plain, plain),
        };
        let (Some(_key_type), Some(key_b64)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(key) = parse_public_key_base64(key_b64) {
            out.push(KnownHostEntry {
                line: line_no,
                kind,
                patterns: patterns.to_string(),
                key,
            });
        }
    }
    Ok(out)
}

/// Match `(host, port)` against an OpenSSH comma-separated `known_hosts` pattern list
/// supporting `*`, `?`, `[host]:port` (including explicit `[host]:22`), `!negation`,
/// and OpenSSH `HashKnownHosts` (`|1|<base64-salt>|<base64-hmac-sha1>`) entries.
pub fn match_host_patterns(host: &str, port: u16, patterns: &str) -> bool {
    let host_lower = host.to_ascii_lowercase();
    let bracketed = format!("[{host_lower}]:{port}");
    let targets: [&str; 2] = if port == 22 {
        [host_lower.as_str(), bracketed.as_str()]
    } else {
        [bracketed.as_str(), bracketed.as_str()]
    };
    let target_slice = if port == 22 {
        &targets[..2]
    } else {
        &targets[..1]
    };

    let mut matched = false;
    for raw in patterns.split(',') {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if pat.starts_with("|1|") {
            if target_slice
                .iter()
                .any(|t| match_hashed_known_host_pattern(pat, t))
            {
                matched = true;
            }
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            let neg_lower = neg.to_ascii_lowercase();
            if target_slice.iter().any(|t| wildcard_match(&neg_lower, t)) {
                return false;
            }
        } else {
            let pat_lower = pat.to_ascii_lowercase();
            if target_slice.iter().any(|t| wildcard_match(&pat_lower, t)) {
                matched = true;
            }
        }
    }
    matched
}

/// Match an OpenSSH `|1|<base64-salt>|<base64-hmac-sha1>` hashed hostname pattern.
fn match_hashed_known_host_pattern(pattern: &str, target: &str) -> bool {
    let Some(rest) = pattern.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    if hash_b64.contains('|') {
        return false;
    }
    let (Some(salt), Some(expected)) = (decode_b64_standard(salt_b64), decode_b64_standard(hash_b64))
    else {
        return false;
    };
    if salt.len() != 20 || expected.len() != 20 {
        return false;
    }
    let computed = hmac_sha1(&salt, target.as_bytes());
    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Minimal standard Base64 decoder (RFC 4648) strictly for 20-byte `known_hosts` `|1|` salts/hashes.
fn decode_b64_standard(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) || bytes.len() > 64 {
        return None;
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            break;
        }
        let c = val(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            break;
        }
        let d = val(chunk[3])?;
        out.push((c << 6) | d);
    }
    Some(out)
}

/// RFC 3174 SHA-1 used exclusively for OpenSSH `HashKnownHosts` (`|1|...`) hostname matching.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// RFC 2104 HMAC-SHA1 used exclusively for OpenSSH `HashKnownHosts` (`|1|...`) hostname matching.
fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1_digest(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 84];
    for (i, &b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..84].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

/// Iterative glob matcher supporting `*` (0+ chars) and `?` (1 char) without backtracking blowup.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::certificate;

    fn test_ed25519_key(seed: u8) -> PrivateKey {
        let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
        PrivateKey::from(kp)
    }

    fn test_ecdsa_pubkey() -> PublicKey {
        // Uncompressed SEC1 encoding of the standard NIST P-256 generator point G (FIPS 186-4).
        let sec1: [u8; 65] = [
            0x04,
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
            0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
            0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
            0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
            0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
            0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
            0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        let ecdsa = russh::keys::ssh_key::public::EcdsaPublicKey::from_sec1_bytes(&sec1)
            .expect("valid P-256 SEC1 point");
        PublicKey::from(russh::keys::ssh_key::public::KeyData::Ecdsa(ecdsa))
    }

    fn encode_b64_standard(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn build_host_cert(
        host_key: &PrivateKey,
        ca_key: &PrivateKey,
        cert_type: CertType,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
        critical_options: &[(&str, &str)],
    ) -> Certificate {
        let nonce = [0x42u8; 32];
        let mut builder = certificate::Builder::new(
            nonce,
            host_key.public_key(),
            valid_after,
            valid_before,
        )
        .expect("cert builder");
        builder.serial(42).expect("serial");
        builder.key_id("test-host-cert").expect("key_id");
        builder.cert_type(cert_type).expect("cert_type");
        for p in principals {
            builder.valid_principal(*p).expect("principal");
        }
        for (name, val) in critical_options {
            builder
                .critical_option(*name, *val)
                .expect("critical_option");
        }
        builder.sign(ca_key).expect("sign cert")
    }

    #[test]
    fn matches_openssh_host_patterns_with_wildcards_ports_and_negation() {
        assert!(match_host_patterns("prod.example.com", 22, "*.example.com"));
        assert!(match_host_patterns(
            "PROD.EXAMPLE.COM",
            22,
            "[prod.example.com]:22"
        ));
        assert!(!match_host_patterns(
            "staging.example.com",
            22,
            "*.example.com,!staging.example.com"
        ));
        assert!(match_host_patterns(
            "db.internal",
            2222,
            "[*.internal]:2222"
        ));
        assert!(!match_host_patterns("db.internal", 22, "[*.internal]:2222"));
        assert!(match_host_patterns("node1.lan", 22, "node?.lan"));

        // OpenSSH `HashKnownHosts` |1|<salt>|<hmac-sha1> pattern matching.
        let salt = [0x5Au8; 20];
        let digest = hmac_sha1(&salt, b"hashed.example.com");
        let hashed_pat = format!(
            "|1|{}|{}",
            encode_b64_standard(&salt),
            encode_b64_standard(&digest)
        );
        assert!(match_host_patterns("HASHED.EXAMPLE.COM", 22, &hashed_pat));
        assert!(!match_host_patterns("other.example.com", 22, &hashed_pat));
    }

    #[test]
    fn verifies_host_certificates_and_enforces_revocation_and_principals() {
        let ca = test_ed25519_key(0x11);
        let other_ca = test_ed25519_key(0x22);
        let host = test_ed25519_key(0x33);

        let dir = std::env::temp_dir().join(format!("fjord-kh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let kh = dir.join("known_hosts");

        let ca_line = format!(
            "@cert-authority *.example.com {}\n",
            ca.public_key().to_openssh().unwrap()
        );
        std::fs::write(&kh, &ca_line).unwrap();

        assert!(has_cert_authority_for_host_in_path(
            "app.example.com",
            22,
            &kh
        ));
        assert!(!has_cert_authority_for_host_in_path("other.org", 22, &kh));

        let good_cert = build_host_cert(
            &host,
            &ca,
            CertType::Host,
            &["app.example.com"],
            1_000,
            2_000,
            &[],
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::TrustedCa { .. }
        ));

        // Unrecognized critical_options must fail closed per PROTOCOL.certkeys §2.2.
        let critical_cert = build_host_cert(
            &host,
            &ca,
            CertType::Host,
            &["app.example.com"],
            1_000,
            2_000,
            &[("force-command", "/bin/false")],
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &critical_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Expired certificate fails closed.
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 2_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Principal mismatch fails closed.
        assert!(matches!(
            verify_server_certificate_in_path("wrong.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // User cert presented as host cert fails closed.
        let user_cert = build_host_cert(
            &host,
            &ca,
            CertType::User,
            &["app.example.com"],
            1_000,
            2_000,
            &[],
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &user_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Untrusted CA fails closed.
        let untrusted_cert = build_host_cert(
            &host,
            &other_ca,
            CertType::Host,
            &["app.example.com"],
            1_000,
            2_000,
            &[],
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &untrusted_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Revoked host key fails closed even when preceded by a non-UTF-8 comment line.
        let mut raw_kh = Vec::new();
        raw_kh.extend_from_slice(b"# non-utf8 comment: \xff\xfe\n");
        raw_kh.extend_from_slice(ca_line.as_bytes());
        raw_kh.extend_from_slice(
            format!(
                "@revoked *.example.com {}\n",
                host.public_key().to_openssh().unwrap()
            )
            .as_bytes(),
        );
        std::fs::write(&kh, &raw_kh).unwrap();
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::Revoked { line: 3 }
        ));
        assert_eq!(
            check_revoked_in_path("app.example.com", 22, host.public_key(), &kh).unwrap(),
            Some(3)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_algorithm_switching_and_case_insensitive_plain_host_keys() {
        let ed_key = test_ed25519_key(0x44);
        let ecdsa_pub = test_ecdsa_pubkey();

        let dir = std::env::temp_dir().join(format!("fjord-kh-alg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let kh = dir.join("known_hosts");

        learn_known_hosts_in_path("Prod.Example.com", 22, ed_key.public_key(), &kh).unwrap();

        // Exact match works case-insensitively.
        assert_eq!(
            check_known_host_key_in_path("PROD.EXAMPLE.COM", 22, ed_key.public_key(), &kh).unwrap(),
            KnownHostCheck::Matched
        );

        // Presenting a different algorithm (ECDSA instead of pinned Ed25519) flags KeyChanged,
        // preventing downgrade to routine TOFU.
        assert_eq!(
            check_known_host_key_in_path("prod.example.com", 22, &ecdsa_pub, &kh)
                .unwrap(),
            KnownHostCheck::KeyChanged { line: 1 }
        );

        // Unknown host returns Unknown.
        assert_eq!(
            check_known_host_key_in_path("other.example.com", 22, ed_key.public_key(), &kh)
                .unwrap(),
            KnownHostCheck::Unknown
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_signature_policy_rejects_legacy_sha1_rsa() {
        assert!(is_allowed_ca_signature_algorithm(&Algorithm::Ed25519));
        assert!(is_allowed_ca_signature_algorithm(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }));
        assert!(is_allowed_ca_signature_algorithm(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }));
        assert!(!is_allowed_ca_signature_algorithm(&Algorithm::Rsa {
            hash: None,
        }));
        assert!(!is_allowed_ca_signature_algorithm(&Algorithm::Dsa));
    }

    #[test]
    fn learn_known_hosts_handles_missing_trailing_newline_and_deduplicates() {
        let key_a = test_ed25519_key(21);
        let key_b = test_ed25519_key(22);

        let dir = std::env::temp_dir().join(format!("fjord-kh-nl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let kh = dir.join("known_hosts");

        // Write an existing entry WITHOUT a trailing newline.
        let line_a = format!("alpha.example.com {}", key_a.public_key().to_openssh().unwrap());
        std::fs::write(&kh, line_a.as_bytes()).unwrap();

        // Learning a second host must prepend '\n' so alpha's entry stays intact.
        learn_known_hosts_in_path("beta.example.com", 2222, key_b.public_key(), &kh).unwrap();
        // Learning the same host a second time must deduplicate without appending a third line.
        learn_known_hosts_in_path("beta.example.com", 2222, key_b.public_key(), &kh).unwrap();

        assert_eq!(
            check_known_host_key_in_path("alpha.example.com", 22, key_a.public_key(), &kh).unwrap(),
            KnownHostCheck::Matched
        );
        assert_eq!(
            check_known_host_key_in_path("beta.example.com", 2222, key_b.public_key(), &kh)
                .unwrap(),
            KnownHostCheck::Matched
        );
        let contents = std::fs::read_to_string(&kh).unwrap();
        assert_eq!(contents.lines().count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn learn_known_hosts_refuses_wildcards_conflicts_revoked_and_writable_files() {
        let key_a = test_ed25519_key(31);
        let key_b = test_ed25519_key(32);

        let dir = std::env::temp_dir().join(format!("fjord-kh-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("known_hosts");

        // Wildcard or metacharacter hostnames must never be written to known_hosts.
        assert!(learn_known_hosts_in_path("*", 22, key_a.public_key(), &kh).is_err());
        assert!(learn_known_hosts_in_path("a,b.example.com", 22, key_a.public_key(), &kh).is_err());

        // Learn key_a for prod.example.com, then refuse silently appending a conflicting key_b.
        learn_known_hosts_in_path("prod.example.com", 22, key_a.public_key(), &kh).unwrap();
        let conflict = learn_known_hosts_in_path("prod.example.com", 22, key_b.public_key(), &kh);
        assert!(conflict.is_err());
        assert_eq!(
            conflict.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        // Refuse TOFU append for a revoked host key.
        let revoked_line = format!(
            "\n@revoked revoked.example.com {}\n",
            key_b.public_key().to_openssh().unwrap()
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(&kh)
            .unwrap()
            .write_all(revoked_line.as_bytes())
            .unwrap();
        let rev_err = learn_known_hosts_in_path("revoked.example.com", 22, key_b.public_key(), &kh);
        assert!(rev_err.is_err());

        // Group/world-writable known_hosts must be refused for both read and write on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(
                check_known_host_key_in_path("prod.example.com", 22, key_a.public_key(), &kh)
                    .is_err()
            );
            assert!(
                learn_known_hosts_in_path("new.example.com", 22, key_a.public_key(), &kh).is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lists_and_atomically_removes_known_hosts_entries() {
        let dir = std::env::temp_dir().join(format!(
            "fjord-kh-list-rm-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("known_hosts");

        let key_a = test_ed25519_key(11);
        let key_b = test_ed25519_key(22);
        let content = format!(
            "# comment line\nalpha.example.com {}\n@cert-authority *.corp.example {}\n",
            key_a.public_key().to_openssh().unwrap(),
            key_b.public_key().to_openssh().unwrap(),
        );
        std::fs::write(&kh, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let entries = list_known_hosts_in(&kh).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].line, 2);
        assert_eq!(entries[0].pattern, "alpha.example.com");
        assert!(!entries[0].is_cert_authority);
        assert_eq!(entries[1].line, 3);
        assert!(entries[1].is_cert_authority);

        remove_known_host_line_in(&kh, 2).unwrap();
        let after = list_known_hosts_in(&kh).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].pattern, "*.corp.example");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
