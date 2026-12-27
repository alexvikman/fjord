//! Built-in Fjord updater supporting Stable (`vX.Y.Z`) and Nightly (`nightly`) channels.
//!
//! Fetches GitHub Releases over HTTPS, verifies downloaded packages against the release's
//! `SHA256SUMS.txt` before touching disk, and applies in-place upgrades for macOS `.app`
//! bundles, Windows `.msi` installs, and portable Windows `.zip` folders.

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// GitHub repository serving Fjord releases.
pub const REPOSITORY: &str = "alexvikman/fjord";
const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;
const MAX_ETAG_BYTES: usize = 256;
const MAX_SUMS_BYTES: usize = 1024 * 1024;
const MAX_SIG_BYTES: usize = 64 * 1024;
const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;

/// OpenSSH `SSHSIG` namespace used to sign stable `vX.Y.Z` release `SHA256SUMS.txt` files.
pub const RELEASE_SIG_NAMESPACE: &str = "fjord-release";
/// OpenSSH `SSHSIG` namespace used to sign rolling `nightly` `SHA256SUMS.txt` files.
pub const NIGHTLY_SIG_NAMESPACE: &str = "fjord-nightly";

/// Trusted Ed25519 public keys (`ssh-ed25519 AAAA...`) authorized to sign stable `vX.Y.Z`
/// releases.
pub const RELEASE_KEYS: &[&str] =
    &["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIPCGgmUm6XdYL0PzdL4iEevvUwQLh/8dR+cGhxmiroB"];

/// Trusted Ed25519 public keys (`ssh-ed25519 AAAA...`) authorized to sign rolling `nightly`
/// pre-releases. Kept separate from [`RELEASE_KEYS`] so CI nightly credentials can never forge a
/// stable release.
pub const NIGHTLY_KEYS: &[&str] =
    &["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM+IOgkOit06uI2tApfdhaOkB586JSfnxjAhu4FIQpBh"];

/// Returns the `(namespace, trusted_keys)` pair required to verify `release`.
pub fn signing_policy_for(release: &ReleaseInfo) -> (&'static str, &'static [&'static str]) {
    if release.is_nightly() {
        (NIGHTLY_SIG_NAMESPACE, NIGHTLY_KEYS)
    } else {
        (RELEASE_SIG_NAMESPACE, RELEASE_KEYS)
    }
}

/// Returns `true` only when the running binary is an installed package AND cryptographic signing
/// keys are compiled in for `release` (or for `channel` when no release is checked yet).
pub fn can_self_install_for_channel(channel: UpdateChannel) -> bool {
    let keys = match channel {
        UpdateChannel::Stable => RELEASE_KEYS,
        UpdateChannel::Nightly => NIGHTLY_KEYS,
    };
    InstallTarget::detect().is_some() && !keys.is_empty()
}

/// Returns `true` only when the running binary is installed AND `release` can be cryptographically
/// verified against compiled-in Ed25519 keys.
pub fn can_self_install_release(release: &ReleaseInfo) -> bool {
    let (_, keys) = signing_policy_for(release);
    InstallTarget::detect().is_some() && !keys.is_empty()
}

/// Verify an OpenSSH `SSHSIG` signature (`SHA256SUMS.sig`) over `sums_bytes` under `namespace`
/// against one of the trusted `allowed_keys` (Ed25519 only). Fails closed when `allowed_keys` is
/// empty.
pub fn verify_checksums_signature(
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    namespace: &str,
    allowed_keys: &[&str],
) -> Result<()> {
    if allowed_keys.is_empty() {
        bail!(
            "in-app updates are disabled: no trusted signing keys configured for namespace '{namespace}'"
        );
    }
    let sig = ssh_key::SshSig::from_pem(sig_bytes)
        .context("failed to parse SHA256SUMS.sig as OpenSSH SSHSIG")?;
    if sig.namespace() != namespace {
        bail!(
            "SHA256SUMS.sig namespace mismatch (expected '{namespace}', got '{}')",
            sig.namespace()
        );
    }
    for key_str in allowed_keys {
        let Ok(pk) = key_str.parse::<ssh_key::PublicKey>() else {
            continue;
        };
        if !matches!(pk.algorithm(), ssh_key::Algorithm::Ed25519) {
            continue;
        }
        if pk.verify(namespace, sums_bytes, &sig).is_ok() {
            return Ok(());
        }
    }
    bail!("SHA256SUMS.sig failed Ed25519 signature verification against trusted keys")
}

/// Allowed HTTPS hosts for GitHub API and release asset downloads.
const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Update release channel selectable in Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateChannel {
    /// Tagged semantic version releases (`vX.Y.Z`).
    Stable,
    /// Rolling nightly builds published on every green push to `main`.
    Nightly,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Nightly => "nightly",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "nightly" => Self::Nightly,
            _ => Self::Stable,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Nightly => "Nightly",
        }
    }
}

/// Commit SHA baked into CI nightly builds via `FJORD_NIGHTLY_COMMIT`; `None` for stable/local builds.
pub fn current_nightly_commit() -> Option<&'static str> {
    option_env!("FJORD_NIGHTLY_COMMIT")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Monotonic CI run sequence baked into nightly builds via `FJORD_NIGHTLY_BUILD_SEQ`
/// (prevents rollback/replay to older signed nightly builds even if release tags are forged).
pub fn current_nightly_build_seq() -> Option<u64> {
    option_env!("FJORD_NIGHTLY_BUILD_SEQ")
        .map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&seq| seq > 0)
}

/// Current Cargo package semantic version.
pub fn current_semver() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Human-readable label for the running build (`"0.1.0"` or `"nightly-76b0d6c"`).
pub fn current_version_label() -> String {
    match current_nightly_commit().and_then(short_sha) {
        Some(short) => format!("nightly-{short}"),
        None => current_semver().to_string(),
    }
}

/// First 7 lowercase hex characters of a commit SHA, if valid.
pub fn short_sha(sha: &str) -> Option<String> {
    let sha = sha.trim();
    (sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| sha[..7].to_ascii_lowercase())
}

/// Parses an immutable nightly tag (`nightly-YYYYMMDD-HHMMSS-<sha>`) or legacy `nightly` tag
/// into a deterministic lexicographical sort key and 7-char lowercase commit SHA.
pub fn parse_nightly_tag(tag: &str, target_commitish: &str) -> Option<(String, String)> {
    if tag == "nightly" {
        return short_sha(target_commitish).map(|sha| ("0".to_string(), sha));
    }
    let rest = tag.strip_prefix("nightly-")?;
    let mut parts = rest.split('-');
    let date = parts.next()?;
    let time = parts.next()?;
    let commit_part = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if time.len() != 6 || !time.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let commit = short_sha(commit_part)?;
    Some((format!("1-{date}-{time}"), commit))
}

/// Release metadata parsed from GitHub Releases API.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    #[allow(dead_code)]
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub target_commitish: String,
    #[allow(dead_code)]
    #[serde(default)]
    pub published_at: String,
    #[allow(dead_code)]
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    pub html_url: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// A single downloadable file attached to a GitHub Release.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

impl ReleaseInfo {
    pub fn is_nightly(&self) -> bool {
        self.tag_name == "nightly" || self.tag_name.starts_with("nightly-")
    }

    pub fn nightly_short_sha(&self) -> Option<String> {
        parse_nightly_tag(&self.tag_name, &self.target_commitish).map(|(_, sha)| sha)
    }

    /// Asset version token used in filenames: `"nightly-<sha>"`, legacy `"nightly"`, or `"0.1.0"`.
    pub fn asset_version(&self) -> String {
        if self.is_nightly() {
            if self.tag_name == "nightly" {
                "nightly".to_string()
            } else if let Some(sha) = self.nightly_short_sha() {
                format!("nightly-{sha}")
            } else {
                "nightly".to_string()
            }
        } else {
            parse_semver_tag(&self.tag_name)
                .unwrap_or(&self.tag_name)
                .to_string()
        }
    }

    /// Human-readable display version (`"0.2.0"` or `"nightly-76b0d6c"`).
    pub fn display_version(&self) -> String {
        if self.is_nightly() {
            match self.nightly_short_sha() {
                Some(short) => format!("nightly-{short}"),
                None => "nightly".to_string(),
            }
        } else {
            self.asset_version()
        }
    }

    /// Decide whether this release should be offered to the currently running build on `channel`.
    pub fn is_update_for(
        &self,
        running_semver: &str,
        running_nightly_commit: Option<&str>,
        channel: UpdateChannel,
    ) -> bool {
        let running_short = running_nightly_commit.and_then(short_sha);
        match channel {
            UpdateChannel::Stable => {
                if self.is_nightly()
                    || self.prerelease
                    || parse_semver_tag(&self.tag_name).is_none()
                {
                    return false;
                }
                // Switching from Nightly back to Stable offers a Stable release at or above our
                // compiled-in base semver (prevents arbitrary downgrade to ancient vulnerable releases).
                if running_short.is_some() {
                    return semver_tuple(&self.asset_version()) >= semver_tuple(running_semver);
                }
                is_newer_semver(&self.asset_version(), running_semver)
            }
            UpdateChannel::Nightly => {
                if self.is_nightly() {
                    match (self.nightly_short_sha(), running_short) {
                        (Some(avail), Some(running)) => avail != running,
                        (Some(_), None) => true,
                        (None, _) => false,
                    }
                } else {
                    is_newer_semver(&self.asset_version(), running_semver)
                }
            }
        }
    }

    pub fn find_asset(&self, name: &str) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

/// Live state of the built-in updater displayed in Settings and the titlebar.
#[derive(Debug, Clone)]
pub enum UpdateState {
    Idle,
    Checking,
    UpToDate {
        checked_channel: UpdateChannel,
    },
    Available {
        release: Box<ReleaseInfo>,
        channel: UpdateChannel,
    },
    Downloading {
        release: Box<ReleaseInfo>,
        progress: f32,
    },
    ReadyToRestart(Box<ReleaseInfo>),
    Failed(String),
}

/// Where the running Fjord binary is installed and how it can upgrade itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum InstallTarget {
    /// macOS `.app` bundle (e.g. `/Applications/Fjord.app`).
    MacApp(PathBuf),
    /// Windows executable in a user-writable directory (portable `.zip` or per-user install).
    WindowsPortableExe(PathBuf),
    /// Windows executable installed per-machine via `.msi` (e.g. `C:\Program Files\Fjord\fjord.exe`).
    WindowsMsi { exe: PathBuf, staging_msi: PathBuf },
}

impl InstallTarget {
    /// Detect whether the currently running Fjord executable supports in-place self-updates.
    pub fn detect() -> Option<Self> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
            // .../Fjord.app/Contents/MacOS/fjord-app
            let app = exe.parent()?.parent()?.parent()?;
            let is_bundle = app.extension().is_some_and(|ext| ext == "app")
                && exe.parent()?.ends_with("Contents/MacOS");
            is_bundle.then(|| Self::MacApp(app.to_path_buf()))
        }
        #[cfg(target_os = "windows")]
        {
            let exe = std::env::current_exe().ok()?;
            let name = exe.file_name()?.to_str()?;
            if !name.eq_ignore_ascii_case("fjord.exe") {
                return None;
            }
            let dir = exe.parent()?;
            if can_write_dir(dir) {
                Some(Self::WindowsPortableExe(exe))
            } else {
                // Never fall back to a shared/world-writable `%TEMP%` directory for elevated MSI staging.
                let cache_base = dirs::cache_dir().or_else(dirs::data_local_dir)?;
                let staging_msi = cache_base
                    .join("Fjord")
                    .join("updates")
                    .join(format!(
                        "Fjord-update-{}-{}.msi",
                        std::process::id(),
                        uuid::Uuid::new_v4().simple()
                    ));
                Some(Self::WindowsMsi { exe, staging_msi })
            }
        }
        #[cfg(not(any(
            all(target_os = "macos", target_arch = "aarch64"),
            target_os = "windows"
        )))]
        {
            None
        }
    }

    /// Release asset filename matching this install target.
    pub fn asset_name(&self, release: &ReleaseInfo) -> String {
        let ver = release.asset_version();
        match self {
            Self::MacApp(_) => format!("Fjord-{ver}-macos-arm64.app.zip"),
            Self::WindowsPortableExe(_) => format!("Fjord-{ver}-windows-x86_64.zip"),
            Self::WindowsMsi { .. } => format!("Fjord-{ver}-windows-x86_64.msi"),
        }
    }

    /// Remove leftover `.old` / staging artifacts left behind after a previous self-update
    /// (including nonce-suffixed macOS staging directories and old-PID Windows `.msi` installers).
    pub fn cleanup_previous_update(&self) {
        match self {
            Self::MacApp(app) => {
                if let Some(parent) = app.parent()
                    && let Some(app_name) = app.file_name().and_then(|n| n.to_str())
                    && let Ok(entries) = fs::read_dir(parent)
                {
                    let old_name = format!(".{app_name}.old");
                    let update_prefix = format!(".{app_name}.update");
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let Some(name_str) = name.to_str() else {
                            continue;
                        };
                        if name_str == old_name
                            || name_str == update_prefix
                            || name_str.starts_with(&format!("{update_prefix}-"))
                            || name_str.starts_with(&format!("{update_prefix}."))
                        {
                            let path = entry.path();
                            let Ok(meta) = fs::symlink_metadata(&path) else {
                                continue;
                            };
                            if meta.file_type().is_symlink() {
                                continue;
                            }
                            if meta.is_dir() {
                                let _ = fs::remove_dir_all(&path);
                            } else {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                }
            }
            Self::WindowsPortableExe(exe) => {
                if let Ok(old) = sibling_hidden(exe, "old")
                    && fs::symlink_metadata(&old).is_ok_and(|m| m.file_type().is_file())
                {
                    let _ = fs::remove_file(old);
                }
                if let Some(parent) = exe.parent() {
                    for name in WINDOWS_ZIP_ALLOWLIST {
                        let tmp = parent.join(format!(".{name}.new"));
                        if fs::symlink_metadata(&tmp).is_ok_and(|m| m.file_type().is_file()) {
                            let _ = fs::remove_file(tmp);
                        }
                    }
                }
            }
            Self::WindowsMsi { staging_msi, .. } => {
                if let Some(updates_dir) = staging_msi.parent()
                    && let Ok(entries) = fs::read_dir(updates_dir)
                {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let Some(name_str) = name.to_str() else {
                            continue;
                        };
                        if name_str.starts_with("Fjord-update-") && name_str.ends_with(".msi") {
                            let path = entry.path();
                            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Apply a SHA-256-verified update package to this install target.
    pub fn install_verified_package(&self, release: &ReleaseInfo, bytes: &[u8]) -> Result<()> {
        match self {
            Self::MacApp(app) => install_mac_app(app, release, bytes),
            Self::WindowsPortableExe(exe) => install_windows_portable_zip(exe, bytes),
            Self::WindowsMsi { staging_msi, .. } => stage_windows_msi(staging_msi, bytes),
        }
    }

    /// Launch the newly installed version (or MSI upgrade helper) before the current process exits.
    pub fn launch_updated(&self) -> Result<()> {
        match self {
            Self::MacApp(app) => {
                let status = Command::new("/usr/bin/open")
                    .arg("-n")
                    .arg(app)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .context("failed to relaunch updated Fjord.app")?;
                if !status.success() {
                    bail!("open exited with {status}");
                }
                Ok(())
            }
            Self::WindowsPortableExe(exe) => {
                Command::new(exe)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("failed to relaunch updated fjord.exe")?;
                Ok(())
            }
            Self::WindowsMsi { exe, staging_msi } => launch_windows_msi_upgrade(exe, staging_msi),
        }
    }
}

/// Remove any `.old` leftovers from a previous in-place update (called once at startup).
pub fn cleanup_stale_update_files() {
    if let Some(target) = InstallTarget::detect() {
        target.cleanup_previous_update();
    }
}

/// Parse a `vX.Y.Z` tag into `"X.Y.Z"`.
pub fn parse_semver_tag(tag: &str) -> Option<&str> {
    let ver = tag.strip_prefix('v')?;
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(ver)
    } else {
        None
    }
}

fn semver_tuple(ver: &str) -> (u64, u64, u64) {
    let mut parts = ver.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    semver_tuple(candidate) > semver_tuple(current)
}

/// Validate that a download URL uses HTTPS on port 443 (default) and points to an allowlisted
/// GitHub host, with no userinfo, control characters, or shell-unsafe characters.
pub fn validate_download_url(url: &str) -> Result<()> {
    if url.is_empty() || url.len() > 4096 {
        bail!("refusing empty or oversized update URL");
    }
    if url
        .bytes()
        .any(|b| !(0x21..=0x7E).contains(&b) || matches!(b, b'\\' | b'"' | b'\'' | b'<' | b'>' | b'`' | b'^' | b'|'))
    {
        bail!("refusing update URL containing unsafe characters");
    }
    let uri: ureq::http::Uri = url.parse().context("malformed update URL")?;
    if uri.scheme_str() != Some("https") {
        bail!("refusing non-HTTPS update URL");
    }
    let authority = uri
        .authority()
        .context("refusing update URL without authority")?;
    if authority.as_str().contains('@') {
        bail!("refusing update URL with userinfo");
    }
    if let Some(port) = authority.port_u16()
        && port != 443
    {
        bail!("refusing update URL with non-standard port {port}");
    }
    let host = authority.host().to_ascii_lowercase();
    if ALLOWED_DOWNLOAD_HOSTS.contains(&host.as_str()) {
        Ok(())
    } else {
        bail!("refusing update download from untrusted host '{host}'")
    }
}

/// Strictly validate a browser-openable release page URL (must point to this repo's GitHub
/// Releases pages with safe path characters and no query string).
pub fn validate_release_page_url(url: &str) -> Result<()> {
    validate_download_url(url)?;
    let uri: ureq::http::Uri = url.parse().context("malformed release URL")?;
    let host = uri
        .authority()
        .map(|a| a.host().to_ascii_lowercase())
        .unwrap_or_default();
    if host != "github.com" {
        bail!("refusing release page URL outside github.com");
    }
    if uri.query().is_some() {
        bail!("refusing release page URL with query parameters");
    }
    let expected_prefix = format!("/{REPOSITORY}/releases/");
    let path = uri.path();
    if !path.starts_with(&expected_prefix)
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        bail!("refusing unexpected release page path '{path}'");
    }
    Ok(())
}

const MAX_REDIRECTS: usize = 5;

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(concat!("Fjord/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    if loc.starts_with('/') && !loc.starts_with("//") {
        let base: ureq::http::Uri = current_url.parse().context("invalid base URL")?;
        let authority = base
            .authority()
            .context("base URL missing authority")?
            .as_str();
        return Ok(format!("https://{authority}{loc}"));
    }
    bail!("refusing non-HTTPS or scheme-relative redirect target")
}

fn http_get_following_allowlisted_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    if_none_match: Option<&str>,
    send_github_api_headers: bool,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut current_url = initial_url.to_string();
    for hop in 0..=MAX_REDIRECTS {
        validate_download_url(&current_url)?;
        let mut req = agent.get(&current_url);
        if hop == 0 {
            if send_github_api_headers {
                req = req
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
            }
            if let Some(etag) = if_none_match {
                req = req.header("If-None-Match", etag);
            }
        }
        let response = req
            .call()
            .with_context(|| format!("HTTP request failed for {current_url}"))?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                bail!("too many redirects while downloading update");
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .context("redirect response missing Location header")?;
            current_url = resolve_redirect_url(&current_url, location)?;
            continue;
        }
        return Ok(response);
    }
    bail!("too many redirects while downloading update")
}

fn read_bounded_response(
    response: ureq::http::Response<ureq::Body>,
    max_bytes: usize,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>> {
    let content_len = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    if let Some(len) = content_len
        && len as usize > max_bytes
    {
        bail!("update response exceeds maximum allowed size ({len} bytes)");
    }

    let mut reader = response.into_body().into_reader();
    let mut out = Vec::with_capacity(
        content_len
            .map(|l| (l as usize).min(max_bytes))
            .unwrap_or(16 * 1024),
    );
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader.read(&mut buf).context("reading update stream")?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            bail!("update download exceeded maximum allowed size ({max_bytes} bytes)");
        }
        out.extend_from_slice(&buf[..n]);
        on_progress(out.len() as u64, content_len);
    }
    Ok(out)
}

fn http_get_bounded(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    on_progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>> {
    let response = http_get_following_allowlisted_redirects(agent, url, None, false)?;
    read_bounded_response(response, max_bytes, on_progress)
}

/// Validate and normalize an RFC 9110 §8.8.3 `ETag` header value (`"..."` or `W/"..."`).
fn sanitize_etag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ETAG_BYTES {
        return None;
    }
    let quoted = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    if !inner.bytes().all(|b| b == 0x21 || (0x23..=0x7E).contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Default)]
struct FeedCache {
    etag: Option<String>,
    releases: Option<Vec<ReleaseInfo>>,
}

impl FeedCache {
    fn cached_etag(&self) -> Option<String> {
        if self.releases.is_some() {
            self.etag.clone()
        } else {
            None
        }
    }

    fn apply_not_modified(&self) -> Result<Vec<ReleaseInfo>> {
        self.releases
            .clone()
            .context("received HTTP 304 Not Modified without cached releases")
    }

    fn store(&mut self, etag: Option<String>, releases: Vec<ReleaseInfo>) {
        self.etag = etag.and_then(|raw| sanitize_etag(&raw));
        self.releases = Some(releases);
    }
}

static RELEASES_FEED_CACHE: OnceLock<Mutex<FeedCache>> = OnceLock::new();

fn releases_feed_cache() -> &'static Mutex<FeedCache> {
    RELEASES_FEED_CACHE.get_or_init(|| Mutex::new(FeedCache::default()))
}

enum ConditionalResponse {
    NotModified,
    Ok {
        body: Vec<u8>,
        etag: Option<String>,
    },
}

fn http_get_conditional(
    agent: &ureq::Agent,
    url: &str,
    if_none_match: Option<&str>,
    max_bytes: usize,
) -> Result<ConditionalResponse> {
    let response = http_get_following_allowlisted_redirects(agent, url, if_none_match, true)?;

    if response.status().as_u16() == 304 {
        return Ok(ConditionalResponse::NotModified);
    }

    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_etag);
    let body = read_bounded_response(response, max_bytes, |_, _| {})?;
    Ok(ConditionalResponse::Ok { body, etag })
}

/// Select the best candidate release from a GitHub Releases list for `channel`.
pub fn select_release_for_channel(
    releases: &[ReleaseInfo],
    channel: UpdateChannel,
) -> Option<ReleaseInfo> {
    let stable = releases
        .iter()
        .filter(|r| !r.draft && !r.prerelease && parse_semver_tag(&r.tag_name).is_some())
        .max_by_key(|r| semver_tuple(&r.asset_version()))
        .cloned();

    if channel == UpdateChannel::Stable {
        return stable;
    }

    let nightly_entries: Vec<&ReleaseInfo> = releases
        .iter()
        .filter(|r| !r.draft && r.is_nightly())
        .collect();

    // Nightly always tracks the newest published nightly pre-release (ordered deterministically
    // by embedded tag timestamp, never by `published_at`). If published nightly entries exist
    // but none parse cleanly, fail closed instead of silently falling back to stable. Fall back
    // to the latest stable release only when no published nightly release exists at all.
    if !nightly_entries.is_empty() {
        return nightly_entries
            .into_iter()
            .filter_map(|r| {
                let (order, _) = parse_nightly_tag(&r.tag_name, &r.target_commitish)?;
                Some((order, r))
            })
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(_, r)| r.clone());
    }

    stable
}

/// Query GitHub Releases for an update on `channel`.
///
/// Uses RFC 9110 §13 conditional requests (`ETag` / `If-None-Match` → `304 Not Modified`)
/// so repeated checks reuse the cached release list without consuming GitHub's
/// unauthenticated API rate limit.
pub fn check_for_update(channel: UpdateChannel) -> Result<Option<ReleaseInfo>> {
    let agent = http_agent();
    let url = format!("https://api.github.com/repos/{REPOSITORY}/releases?per_page=30");
    let cached_etag = releases_feed_cache()
        .lock()
        .ok()
        .and_then(|c| c.cached_etag());

    let releases = match http_get_conditional(&agent, &url, cached_etag.as_deref(), MAX_FEED_BYTES)?
    {
        ConditionalResponse::NotModified => releases_feed_cache()
            .lock()
            .map_err(|_| anyhow::anyhow!("releases feed cache lock poisoned"))?
            .apply_not_modified()?,
        ConditionalResponse::Ok { body, etag } => {
            let parsed: Vec<ReleaseInfo> = serde_json::from_slice(&body)
                .context("failed to parse GitHub Releases response")?;
            if let Ok(mut cache) = releases_feed_cache().lock() {
                cache.store(etag, parsed.clone());
            }
            parsed
        }
    };

    let candidate = select_release_for_channel(&releases, channel);
    let running_semver = current_semver();
    let running_nightly = current_nightly_commit();
    Ok(candidate.filter(|r| r.is_update_for(running_semver, running_nightly, channel)))
}

/// Parse `SHA256SUMS.txt` (`<64-hex>  <filename>`) and return the expected lowercase hex digest.
pub fn parse_sha256_for_asset(sums_text: &str, asset_name: &str) -> Result<String> {
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let clean_file = file.trim_start_matches('*');
        if clean_file == asset_name {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("malformed SHA-256 digest in SHA256SUMS.txt for {asset_name}");
            }
            return Ok(hash.to_ascii_lowercase());
        }
    }
    bail!("SHA256SUMS.txt does not contain an entry for {asset_name}")
}

/// Parse the signed `# fjord-meta: channel=nightly seq=<u64>` header from `SHA256SUMS.txt`.
pub fn parse_signed_nightly_seq(sums_text: &str) -> Option<u64> {
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("# fjord-meta:") else {
            continue;
        };
        let mut is_nightly = false;
        let mut seq: Option<u64> = None;
        for token in rest.split_whitespace() {
            if token == "channel=nightly" {
                is_nightly = true;
            } else if let Some(val) = token.strip_prefix("seq=") {
                seq = val.parse::<u64>().ok().filter(|&n| n > 0);
            }
        }
        if is_nightly {
            return seq;
        }
    }
    None
}

/// Enforce monotonic anti-rollback policy using the Ed25519-signed `SHA256SUMS.txt` metadata
/// and compiled-in version/sequence numbers before installing an update.
fn verify_anti_rollback(
    release: &ReleaseInfo,
    sums_text: &str,
    running_semver: &str,
    running_nightly_commit: Option<&str>,
    running_nightly_seq: Option<u64>,
) -> Result<()> {
    if release.is_nightly() {
        // Always require signed monotonic build sequence metadata on nightly updates — even
        // when switching from Stable (`running_nightly_seq == None`) — so ancient pre-metadata
        // nightly artifacts cannot be replayed under a forged release tag.
        let signed_seq = parse_signed_nightly_seq(sums_text).context(
            "refusing nightly update: signed SHA256SUMS.txt is missing monotonic build sequence metadata",
        )?;
        if let Some(running_seq) = running_nightly_seq
            && signed_seq <= running_seq
        {
            bail!(
                "refusing nightly rollback/replay (signed build seq {signed_seq} <= running seq {running_seq})"
            );
        }
    } else {
        let candidate_ver = release.asset_version();
        let allow = if running_nightly_commit.is_some() {
            semver_tuple(&candidate_ver) >= semver_tuple(running_semver)
        } else {
            is_newer_semver(&candidate_ver, running_semver)
        };
        if !allow {
            bail!(
                "refusing stable downgrade to {candidate_ver} (running {running_semver})"
            );
        }
    }
    Ok(())
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Download, verify Ed25519 `SHA256SUMS.sig` + SHA-256 checksum, and stage/install `release`.
pub fn download_and_install(
    release: &ReleaseInfo,
    target: &InstallTarget,
    mut on_progress: impl FnMut(f32),
) -> Result<()> {
    let (namespace, allowed_keys) = signing_policy_for(release);
    if allowed_keys.is_empty() {
        bail!(
            "in-app installation requires compiled-in signing keys; please download the installer from GitHub Releases"
        );
    }

    let asset_name = target.asset_name(release);
    let pkg_asset = release
        .find_asset(&asset_name)
        .with_context(|| format!("release {} does not contain {asset_name}", release.tag_name))?;
    let sums_asset = release
        .find_asset("SHA256SUMS.txt")
        .with_context(|| format!("release {} is missing SHA256SUMS.txt", release.tag_name))?;
    let sig_asset = release
        .find_asset("SHA256SUMS.sig")
        .with_context(|| format!("release {} is missing SHA256SUMS.sig", release.tag_name))?;

    let agent = http_agent();
    on_progress(0.02);
    let sums_bytes = http_get_bounded(
        &agent,
        &sums_asset.browser_download_url,
        MAX_SUMS_BYTES,
        |_, _| {},
    )?;
    let sig_bytes = http_get_bounded(
        &agent,
        &sig_asset.browser_download_url,
        MAX_SIG_BYTES,
        |_, _| {},
    )?;
    verify_checksums_signature(&sums_bytes, &sig_bytes, namespace, allowed_keys)?;

    let sums_text =
        std::str::from_utf8(&sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    verify_anti_rollback(
        release,
        sums_text,
        current_semver(),
        current_nightly_commit(),
        current_nightly_build_seq(),
    )?;
    let expected_hash = parse_sha256_for_asset(sums_text, &asset_name)?;

    let pkg_bytes = http_get_bounded(
        &agent,
        &pkg_asset.browser_download_url,
        MAX_PACKAGE_BYTES,
        |downloaded, total| {
            let pct = match total {
                Some(t) if t > 0 => 0.05 + 0.85 * (downloaded as f32 / t as f32).clamp(0.0, 1.0),
                _ => 0.25,
            };
            on_progress(pct);
        },
    )?;

    on_progress(0.92);
    let actual_hash = sha256_hex(&pkg_bytes);
    if actual_hash != expected_hash {
        bail!("SHA-256 mismatch for {asset_name} (expected {expected_hash}, got {actual_hash})");
    }

    on_progress(0.96);
    target.install_verified_package(release, &pkg_bytes)?;
    on_progress(1.0);
    Ok(())
}

/// Open a release URL in the user's default web browser via native OS APIs (never via a shell).
pub fn open_release_url(url: &str, cx: &mut gpui::App) {
    if validate_release_page_url(url).is_err() {
        return;
    }
    cx.open_url(url);
}

fn sibling_hidden(path: &Path, suffix: &str) -> Result<PathBuf> {
    let name = path.file_name().context("path has no file name")?;
    let parent = path.parent().context("path has no parent directory")?;
    Ok(parent.join(format!(".{}.{suffix}", name.to_string_lossy())))
}

#[cfg(target_os = "windows")]
fn can_write_dir(dir: &Path) -> bool {
    let probe = dir.join(format!(".fjord-update-probe-{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if let Ok(meta) = fs::symlink_metadata(parent)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            bail!("refusing symlinked or non-directory update parent path");
        }
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to overwrite symlink at {}", path.display());
    }
    let _ = fs::remove_file(path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

const EXPECTED_BUNDLE_ID: &str = "io.github.alexvikman.fjord";

/// Extract the top-level (`<dict>` depth == 1) `<string>` value for `key` from an XML plist
/// document so nested dictionaries can never spoof `CFBundleIdentifier` or version keys.
fn plist_string_value(xml: &str, key: &str) -> Option<String> {
    let mut depth: usize = 0;
    let mut pos: usize = 0;
    let mut want_string_at_depth_1 = false;
    while pos < xml.len() {
        let rel = xml[pos..].find('<')?;
        let tag_start = pos + rel;
        let rel_end = xml[tag_start..].find('>')?;
        let tag_end = tag_start + rel_end + 1;
        let tag = xml[tag_start..tag_end].trim();
        pos = tag_end;

        if tag.starts_with("<!--") {
            continue;
        }
        if tag == "<dict>" {
            depth += 1;
            want_string_at_depth_1 = false;
        } else if tag == "</dict>" {
            depth = depth.saturating_sub(1);
            want_string_at_depth_1 = false;
        } else if depth == 1 && tag == "<key>" {
            let close = xml[pos..].find("</key>")?;
            let found_key = xml[pos..pos + close].trim();
            pos += close + "</key>".len();
            want_string_at_depth_1 = found_key == key;
        } else if depth == 1 && want_string_at_depth_1 {
            if tag == "<string>" {
                let close = xml[pos..].find("</string>")?;
                let value = xml[pos..pos + close].trim();
                return (!value.is_empty()).then(|| value.to_string());
            }
            want_string_at_depth_1 = false;
        }
    }
    None
}

/// Verify an unpacked macOS `Info.plist` XML matches the expected bundle ID and release identity.
#[cfg(test)]
fn verify_bundle_plist_xml(xml: &str, release: &ReleaseInfo) -> Result<()> {
    verify_bundle_plist_xml_with_min_semver(xml, release, None)
}

fn verify_bundle_plist_xml_with_min_semver(
    xml: &str,
    release: &ReleaseInfo,
    min_nightly_semver: Option<&str>,
) -> Result<()> {
    let bundle_id = plist_string_value(xml, "CFBundleIdentifier")
        .context("updated Fjord.app Info.plist is missing CFBundleIdentifier")?;
    if bundle_id != EXPECTED_BUNDLE_ID {
        bail!(
            "updated Fjord.app has unexpected CFBundleIdentifier {bundle_id:?} (expected {EXPECTED_BUNDLE_ID:?})"
        );
    }
    if let Some(exec) = plist_string_value(xml, "CFBundleExecutable")
        && exec != "fjord-app"
    {
        bail!("updated Fjord.app has unexpected CFBundleExecutable {exec:?}");
    }

    let plist_commit =
        plist_string_value(xml, "FjordNightlyCommit").and_then(|raw| short_sha(&raw));

    if release.is_nightly() {
        let expected_commit = release
            .nightly_short_sha()
            .context("nightly release is missing a valid commit SHA")?;
        if release.tag_name.starts_with("nightly-") {
            let actual = plist_commit
                .context("updated nightly Fjord.app Info.plist is missing FjordNightlyCommit")?;
            if actual != expected_commit {
                bail!(
                    "updated nightly Fjord.app commit mismatch (expected {expected_commit}, got {actual})"
                );
            }
        } else if let Some(actual) = plist_commit
            && actual != expected_commit
        {
            bail!(
                "updated nightly Fjord.app commit mismatch (expected {expected_commit}, got {actual})"
            );
        }
        if let (Some(min_ver), Some(actual_ver)) = (
            min_nightly_semver,
            plist_string_value(xml, "CFBundleShortVersionString"),
        ) && semver_tuple(&actual_ver) < semver_tuple(min_ver)
        {
            bail!(
                "refusing nightly bundle downgrade to base version {actual_ver} (running {min_ver})"
            );
        }
    } else {
        if plist_commit.is_some() {
            bail!("expected a stable Fjord.app bundle, but Info.plist carries FjordNightlyCommit");
        }
        let expected_ver = release.asset_version();
        let actual_ver = plist_string_value(xml, "CFBundleShortVersionString")
            .context("updated Fjord.app Info.plist is missing CFBundleShortVersionString")?;
        if actual_ver != expected_ver {
            bail!("updated Fjord.app version mismatch (expected {expected_ver}, got {actual_ver})");
        }
    }
    Ok(())
}

fn verify_macos_bundle_identity(app: &Path, release: &ReleaseInfo) -> Result<()> {
    let plist_path = app.join("Contents").join("Info.plist");
    let plist_meta = fs::symlink_metadata(&plist_path)
        .with_context(|| format!("missing {}", plist_path.display()))?;
    if plist_meta.file_type().is_symlink() || !plist_meta.file_type().is_file() {
        bail!("updated Fjord.app Info.plist is a symlink or non-regular file");
    }
    let bin_path = app.join("Contents").join("MacOS").join("fjord-app");
    let bin_meta = fs::symlink_metadata(&bin_path)
        .with_context(|| format!("missing {}", bin_path.display()))?;
    if bin_meta.file_type().is_symlink() || !bin_meta.file_type().is_file() {
        bail!("updated Fjord.app binary is a symlink or non-regular file");
    }
    let output = Command::new("/usr/bin/plutil")
        .args(["-convert", "xml1", "-o", "-"])
        .arg(&plist_path)
        .output()
        .with_context(|| format!("failed to inspect {}", plist_path.display()))?;
    if !output.status.success() {
        bail!(
            "plutil failed to read {} ({})",
            plist_path.display(),
            output.status
        );
    }
    let xml = String::from_utf8(output.stdout).context("Info.plist XML is not valid UTF-8")?;
    verify_bundle_plist_xml_with_min_semver(&xml, release, Some(current_semver()))
}

/// Pre-validate a macOS `.app.zip` archive before invoking `/usr/bin/ditto` to block zip-slip,
/// archive symlinks, excessive entry counts, and decompression bombs.
fn validate_mac_app_zip(zip_bytes: &[u8]) -> Result<()> {
    const MAX_MAC_ZIP_ENTRIES: usize = 512;
    const MAX_MAC_ZIP_UNCOMPRESSED: u64 = 512 * 1024 * 1024;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .context("failed to inspect macOS update zip archive")?;
    if archive.is_empty() || archive.len() > MAX_MAC_ZIP_ENTRIES {
        bail!(
            "macOS update zip entry count {} out of bounds (1..={MAX_MAC_ZIP_ENTRIES})",
            archive.len()
        );
    }
    let mut total_uncompressed: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let entry_name = entry
            .name()
            .map_err(|e| anyhow::anyhow!("invalid entry name in macOS update zip: {e}"))?
            .into_owned();
        if entry.is_symlink() {
            bail!("refusing symlink entry `{entry_name}` inside macOS update zip");
        }
        let Some(enclosed) = entry.enclosed_name() else {
            bail!("refusing unsafe path `{entry_name}` inside macOS update zip");
        };
        let first = enclosed.components().next();
        if first != Some(std::path::Component::Normal(std::ffi::OsStr::new("Fjord.app"))) {
            bail!("refusing entry `{entry_name}` outside Fjord.app/ inside macOS update zip");
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > MAX_MAC_ZIP_UNCOMPRESSED {
            bail!("macOS update zip exceeds 512 MiB uncompressed safety limit");
        }
    }
    Ok(())
}

fn install_mac_app(app: &Path, release: &ReleaseInfo, zip_bytes: &[u8]) -> Result<()> {
    validate_mac_app_zip(zip_bytes)?;

    let nonce = format!("update-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
    let staging = sibling_hidden(app, &nonce)?;
    let old = sibling_hidden(app, &format!("old-{nonce}"))?;
    let archive = sibling_hidden(app, &format!("{nonce}.zip"))?;

    let _ = fs::remove_dir_all(&staging);
    if let Ok(m) = fs::symlink_metadata(&old)
        && !m.file_type().is_symlink()
    {
        let _ = fs::remove_dir_all(&old);
    }
    let _ = fs::remove_file(&archive);

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .context("failed to create private macOS update staging directory")?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&staging)?;
    }

    write_private_file(&archive, zip_bytes)?;

    let unpack = Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(&archive)
        .arg(&staging)
        .status()
        .context("failed to run /usr/bin/ditto")?;
    let _ = fs::remove_file(&archive);
    if !unpack.success() {
        let _ = fs::remove_dir_all(&staging);
        bail!("ditto failed to unpack update archive ({unpack})");
    }

    let new_app = staging.join("Fjord.app");
    let new_app_ok = fs::symlink_metadata(&new_app)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false);
    if !new_app_ok {
        let _ = fs::remove_dir_all(&staging);
        bail!("update archive did not contain a real Fjord.app bundle");
    }

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&new_app)
        .status()
        .context("failed to verify updated bundle signature")?;
    if !verify.success() {
        let _ = fs::remove_dir_all(&staging);
        bail!("updated Fjord.app failed codesign verification");
    }

    if let Err(err) = verify_macos_bundle_identity(&new_app, release) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    fs::rename(app, &old).context("failed to move running Fjord.app aside")?;
    if let Err(err) = fs::rename(&new_app, app) {
        let _ = fs::rename(&old, app);
        let _ = fs::remove_dir_all(&staging);
        return Err(err).context("failed to move updated Fjord.app into place");
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

/// Strict allowlist of filenames extracted from a portable Windows update zip.
const WINDOWS_ZIP_ALLOWLIST: &[&str] = &["fjord.exe", "fjord_app.pdb", "README.md", "LICENSE"];

fn install_windows_portable_zip(exe: &Path, zip_bytes: &[u8]) -> Result<()> {
    let dir = exe.parent().context("fjord.exe has no parent directory")?;
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .context("failed to open Windows update archive")?;

    let mut extracted: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let mut seen_names: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
    let mut cumulative_bytes: usize = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .context("failed to read entry in Windows update archive")?;
        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() {
            bail!("refusing symlink entry in Windows update archive");
        }
        let raw_name = entry
            .name()
            .context("invalid entry name in Windows update archive")?
            .into_owned();
        // Reject any nested paths or traversal segments; only top-level allowlisted files.
        let Some(&allowed) = WINDOWS_ZIP_ALLOWLIST
            .iter()
            .find(|&&ok| ok.eq_ignore_ascii_case(&raw_name))
        else {
            continue;
        };
        if !seen_names.insert(allowed) {
            bail!("duplicate allowlisted entry {allowed} in Windows update archive");
        }
        let remaining_budget = MAX_PACKAGE_BYTES.saturating_sub(cumulative_bytes);
        let cap = (entry.size() as usize).min(remaining_budget);
        let mut buf = Vec::with_capacity(cap);
        entry
            .take((remaining_budget + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > remaining_budget {
            bail!("Windows update archive exceeds cumulative size limit");
        }
        cumulative_bytes = cumulative_bytes.saturating_add(buf.len());
        extracted.push((allowed, buf));
    }

    if !extracted.iter().any(|(name, _)| *name == "fjord.exe") {
        bail!("Windows update archive did not contain fjord.exe");
    }

    let old_exe = sibling_hidden(exe, "old")?;
    let _ = fs::remove_file(&old_exe);

    for (name, data) in &extracted {
        let dest = dir.join(name);
        let tmp = dir.join(format!(".{name}.new"));
        write_private_file(&tmp, data)?;
        if *name == "fjord.exe" {
            fs::rename(exe, &old_exe).context("failed to rename running fjord.exe aside")?;
            if let Err(err) = fs::rename(&tmp, &dest) {
                let _ = fs::rename(&old_exe, exe);
                let _ = fs::remove_file(&tmp);
                return Err(err).context("failed to move updated fjord.exe into place");
            }
        } else {
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                let _ = fs::remove_file(&tmp);
                bail!("refusing to overwrite symlink at {}", dest.display());
            }
            let _ = fs::remove_file(&dest);
            if let Err(err) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }
    }
    Ok(())
}

static STAGED_MSI_SHA256: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn stage_windows_msi(staging_msi: &Path, msi_bytes: &[u8]) -> Result<()> {
    write_private_file(staging_msi, msi_bytes)?;
    let digest = sha256_hex(msi_bytes);
    if let Ok(mut guard) = STAGED_MSI_SHA256.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(digest);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn launch_windows_msi_upgrade(exe: &Path, staging_msi: &Path) -> Result<()> {
    // Pass all dynamic values via environment variables (zero string interpolation into PowerShell
    // so ASCII/Unicode quotes or special directory characters can never break out of quoting),
    // resolve binaries strictly under `%SystemRoot%\System32`, and re-verify the staged MSI's
    // SHA-256 digest immediately prior to launching `msiexec.exe`.
    let expected_sha256 = STAGED_MSI_SHA256
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .context("staged MSI SHA-256 digest missing; refusing unverified MSI launch")?;

    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let powershell_exe = system_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");

    let staging_msi_str = staging_msi.to_string_lossy();
    if staging_msi_str.contains('"') || staging_msi_str.contains('\0') {
        bail!("staged MSI path contains disallowed characters");
    }

    // Hold a read-only FileShare.Read handle open on the staged MSI from SHA-256 verification
    // straight through `msiexec.exe` completion so no unprivileged local process can swap,
    // overwrite, or rename the MSI during the UAC elevation window (eliminating LPE TOCTOU).
    const UPGRADE_SCRIPT: &str = "\
        $ErrorActionPreference='Stop'; \
        $fs = $null; \
        try { \
            try { Wait-Process -Id ([int]$env:FJORD_UPDATE_PID) -Timeout 30 } catch {}; \
            $fs = [System.IO.File]::Open($env:FJORD_UPDATE_MSI, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); \
            $sha = [System.Security.Cryptography.SHA256]::Create(); \
            try { $hashBytes = $sha.ComputeHash($fs) } finally { $sha.Dispose() }; \
            $actual = ([System.BitConverter]::ToString($hashBytes) -replace '-','').ToLowerInvariant(); \
            if ($actual -ne $env:FJORD_UPDATE_SHA256) { exit 2 }; \
            $msiexec = Join-Path $env:SystemRoot 'System32\\msiexec.exe'; \
            $quotedMsi = '\"' + $env:FJORD_UPDATE_MSI + '\"'; \
            $p = Start-Process -FilePath $msiexec -ArgumentList @('/i', $quotedMsi, '/passive', '/norestart', 'INSTALLDESKTOPSHORTCUT=0') -Wait -PassThru; \
            if ($p -and $p.ExitCode -eq 0 -and (Test-Path -LiteralPath $env:FJORD_UPDATE_EXE)) { \
                Start-Process -FilePath $env:FJORD_UPDATE_EXE \
            } \
        } finally { \
            if ($fs) { try { $fs.Dispose() } catch {} }; \
            Remove-Item -LiteralPath $env:FJORD_UPDATE_MSI -Force -ErrorAction SilentlyContinue \
        }";

    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(&powershell_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            UPGRADE_SCRIPT,
        ])
        .env("FJORD_UPDATE_PID", std::process::id().to_string())
        .env("FJORD_UPDATE_MSI", staging_msi)
        .env("FJORD_UPDATE_EXE", exe)
        .env("FJORD_UPDATE_SHA256", expected_sha256)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("failed to launch Windows Installer upgrade helper")?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn launch_windows_msi_upgrade(_exe: &Path, _staging_msi: &Path) -> Result<()> {
    bail!("Windows MSI upgrades are only supported on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_release(tag: &str, commit: &str, prerelease: bool, published_at: &str) -> ReleaseInfo {
        ReleaseInfo {
            tag_name: tag.to_string(),
            name: tag.to_string(),
            target_commitish: commit.to_string(),
            published_at: published_at.to_string(),
            body: None,
            draft: false,
            prerelease,
            html_url: format!("https://github.com/{REPOSITORY}/releases/tag/{tag}"),
            assets: Vec::new(),
        }
    }

    #[test]
    fn stable_and_nightly_channel_switching_rules() {
        let stable_020 = fake_release("v0.2.0", "main", false, "2026-12-20T08:00:00Z");
        let stable_010 = fake_release("v0.1.0", "main", false, "2026-12-19T08:00:00Z");
        let nightly_new = fake_release("nightly", "abcdef1234567890", true, "2026-12-20T09:00:00Z");

        // Stable user sees newer stable, not same stable, not nightly.
        assert!(stable_020.is_update_for("0.1.0", None, UpdateChannel::Stable));
        assert!(!stable_010.is_update_for("0.1.0", None, UpdateChannel::Stable));
        assert!(!nightly_new.is_update_for("0.1.0", None, UpdateChannel::Stable));

        // Stable user switching to Nightly is offered nightly.
        assert!(nightly_new.is_update_for("0.1.0", None, UpdateChannel::Nightly));

        // Nightly user on same commit is up to date; on older commit gets update.
        assert!(!nightly_new.is_update_for("0.1.0", Some("abcdef1999"), UpdateChannel::Nightly));
        assert!(nightly_new.is_update_for("0.1.0", Some("1111111222"), UpdateChannel::Nightly));

        // Nightly user switching back to Stable is offered latest stable even if semver matches.
        assert!(stable_010.is_update_for("0.1.0", Some("abcdef1"), UpdateChannel::Stable));
    }

    #[test]
    fn select_release_keeps_channels_strictly_separated() {
        let stable_010 = fake_release("v0.1.0", "main", false, "2026-12-20T12:08:03Z");
        let stable_020 = fake_release("v0.2.0", "main", false, "2026-12-21T18:00:00Z");
        let nightly_legacy = fake_release(
            "nightly",
            "00000001f0468e8facf14cc53a8eeb0abe00f82",
            true,
            "2026-12-21T17:00:00Z",
        );
        let nightly_older = fake_release(
            "nightly-20261219-090000-1111111",
            "11111111f0468e8facf14cc53a8eeb0abe00f82",
            true,
            "2026-12-19T09:00:00Z",
        );
        let nightly_newest = fake_release(
            "nightly-20261220-120000-a1b2c3d",
            "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314",
            true,
            "2026-01-01T00:00:00Z",
        );

        let releases = vec![
            stable_010.clone(),
            stable_020.clone(),
            nightly_legacy.clone(),
            nightly_older.clone(),
            nightly_newest.clone(),
        ];

        // Stable always picks highest semver tag.
        let picked_stable =
            select_release_for_channel(&releases, UpdateChannel::Stable).expect("stable");
        assert_eq!(picked_stable.tag_name, "v0.2.0");

        // Nightly deterministically picks newest `nightly-YYYYMMDD-HHMMSS-<sha>` by embedded
        // timestamp, ignoring `published_at` across channels and preferring versioned tags over legacy.
        let picked_nightly =
            select_release_for_channel(&releases, UpdateChannel::Nightly).expect("nightly");
        assert_eq!(picked_nightly.tag_name, "nightly-20261220-120000-a1b2c3d");
        assert_eq!(
            picked_nightly.nightly_short_sha().as_deref(),
            Some("a1b2c3d")
        );

        // Versioned nightly binds per-commit archive filenames; legacy nightly keeps legacy names.
        let mac_target = InstallTarget::MacApp(PathBuf::from("/Applications/Fjord.app"));
        let win_msi = InstallTarget::WindowsMsi {
            exe: PathBuf::from("fjord.exe"),
            staging_msi: PathBuf::from("Fjord-update.msi"),
        };
        assert_eq!(
            mac_target.asset_name(&picked_nightly),
            "Fjord-nightly-a1b2c3d-macos-arm64.app.zip"
        );
        assert_eq!(
            win_msi.asset_name(&picked_nightly),
            "Fjord-nightly-a1b2c3d-windows-x86_64.msi"
        );
        assert_eq!(
            mac_target.asset_name(&nightly_legacy),
            "Fjord-nightly-macos-arm64.app.zip"
        );
        assert_eq!(
            mac_target.asset_name(&picked_stable),
            "Fjord-0.2.0-macos-arm64.app.zip"
        );

        // Replaying an older nightly's SHA256SUMS.txt fails closed because archive filenames carry `<sha>`.
        let older_sums = format!(
            "{}  Fjord-nightly-1111111-macos-arm64.app.zip\n",
            "a".repeat(64)
        );
        assert!(
            parse_sha256_for_asset(&older_sums, &mac_target.asset_name(&picked_nightly)).is_err()
        );

        // Malformed published nightly tag fails closed rather than silently falling back to stable.
        let bad_nightly = fake_release("nightly-invalid", "main", true, "2026-12-20T12:00:00Z");
        assert!(
            select_release_for_channel(&[stable_020.clone(), bad_nightly], UpdateChannel::Nightly)
                .is_none()
        );

        // Nightly falls back to latest stable ONLY if no published nightly exists (missing or draft-only).
        let mut draft_nightly = nightly_newest;
        draft_nightly.draft = true;
        let stable_only = vec![stable_010, stable_020, draft_nightly];
        let fallback =
            select_release_for_channel(&stable_only, UpdateChannel::Nightly).expect("fallback");
        assert_eq!(fallback.tag_name, "v0.2.0");
    }

    #[test]
    fn parses_nightly_tags_and_verifies_bundle_plist_identity() {
        assert_eq!(
            parse_nightly_tag("nightly-20261220-120000-A1B2C3D", "ignored"),
            Some(("1-20261220-120000".to_string(), "a1b2c3d".to_string()))
        );
        assert_eq!(
            parse_nightly_tag("nightly", "abcdef1234567890"),
            Some(("0".to_string(), "abcdef1".to_string()))
        );
        assert_eq!(parse_nightly_tag("nightly-invalid", "abcdef123456"), None);
        assert_eq!(
            parse_nightly_tag("nightly-2026122-120000-abcdef1", "main"),
            None
        );
        assert_eq!(
            parse_nightly_tag("nightly-20261220-120000-nothex!", "main"),
            None
        );

        let stable = fake_release("v0.2.0", "main", false, "2026-12-20T12:00:00Z");
        let nightly = fake_release(
            "nightly-20261220-120000-a1b2c3d",
            "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314",
            true,
            "2026-12-20T12:00:00Z",
        );

        let good_stable_plist = r#"<plist><dict>
            <key>CFBundleIdentifier</key><string>io.github.alexvikman.fjord</string>
            <key>CFBundleShortVersionString</key><string>0.2.0</string>
        </dict></plist>"#;
        let good_nightly_plist = r#"<plist><dict>
            <key>CFBundleIdentifier</key><string>io.github.alexvikman.fjord</string>
            <key>CFBundleShortVersionString</key><string>0.2.0</string>
            <key>FjordNightlyCommit</key><string>a1b2c3d</string>
        </dict></plist>"#;
        let wrong_commit_plist = r#"<plist><dict>
            <key>CFBundleIdentifier</key><string>io.github.alexvikman.fjord</string>
            <key>CFBundleShortVersionString</key><string>0.2.0</string>
            <key>FjordNightlyCommit</key><string>deadbee</string>
        </dict></plist>"#;
        let wrong_bundle_plist = r#"<plist><dict>
            <key>CFBundleIdentifier</key><string>com.evil.spoof</string>
            <key>CFBundleShortVersionString</key><string>0.2.0</string>
        </dict></plist>"#;
        let wrong_ver_plist = r#"<plist><dict>
            <key>CFBundleIdentifier</key><string>io.github.alexvikman.fjord</string>
            <key>CFBundleShortVersionString</key><string>0.1.0</string>
        </dict></plist>"#;

        assert!(verify_bundle_plist_xml(good_stable_plist, &stable).is_ok());
        assert!(verify_bundle_plist_xml(good_nightly_plist, &nightly).is_ok());

        // Nightly rejects missing or mismatched commit.
        assert!(verify_bundle_plist_xml(good_stable_plist, &nightly).is_err());
        assert!(verify_bundle_plist_xml(wrong_commit_plist, &nightly).is_err());
        // Stable rejects nightly plist, wrong version, and wrong bundle ID.
        assert!(verify_bundle_plist_xml(good_nightly_plist, &stable).is_err());
        assert!(verify_bundle_plist_xml(wrong_ver_plist, &stable).is_err());
        assert!(verify_bundle_plist_xml(wrong_bundle_plist, &stable).is_err());
    }

    #[test]
    fn validates_download_urls_and_parses_sha256sums() {
        assert!(
            validate_download_url(
                "https://github.com/alexvikman/fjord/releases/download/nightly/SHA256SUMS.txt"
            )
            .is_ok()
        );
        assert!(validate_download_url("https://objects.githubusercontent.com/some/asset").is_ok());
        assert!(validate_download_url("http://github.com/alexvikman/fjord").is_err());
        assert!(validate_download_url("https://evil.example.com/fjord.zip").is_err());
        assert!(validate_download_url("https://user@github.com/alexvikman/fjord").is_err());
        assert!(validate_download_url("https://github.com:8443/alexvikman/fjord").is_err());
        assert!(validate_download_url("https://github.com/alexvikman/fjord|calc").is_err());
        assert!(validate_download_url("https://github.com/alexvikman/fjord\\evil").is_err());

        // Release page URL validation restricts strictly to this repository's Releases pages.
        assert!(
            validate_release_page_url("https://github.com/alexvikman/fjord/releases/tag/v0.1.0")
                .is_ok()
        );
        assert!(
            validate_release_page_url(
                "https://github.com/alexvikman/fjord/releases/tag/v0.1.0&calc.exe"
            )
            .is_err()
        );
        assert!(
            validate_release_page_url("https://github.com/other/repo/releases/tag/v0.1.0").is_err()
        );
        assert!(
            validate_release_page_url("https://objects.githubusercontent.com/some/asset").is_err()
        );

        // Redirect resolution rejects HTTP downgrades and scheme-relative URLs.
        assert_eq!(
            resolve_redirect_url("https://github.com/a/b", "/c/d").unwrap(),
            "https://github.com/c/d"
        );
        assert!(resolve_redirect_url("https://github.com/a/b", "http://github.com/c").is_err());
        assert!(resolve_redirect_url("https://github.com/a/b", "//evil.example/c").is_err());

        let sums = format!(
            "{}  Fjord-nightly-macos-arm64.app.zip\n{} *Fjord-nightly-windows-x86_64.msi\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256_for_asset(&sums, "Fjord-nightly-macos-arm64.app.zip").unwrap(),
            "a".repeat(64)
        );
        assert_eq!(
            parse_sha256_for_asset(&sums, "Fjord-nightly-windows-x86_64.msi").unwrap(),
            "b".repeat(64)
        );
        assert!(parse_sha256_for_asset(&sums, "missing.zip").is_err());
    }

    #[test]
    fn verifies_ed25519_sshsig_and_fails_closed() {
        let kp_a = ssh_key::private::Ed25519Keypair::from_seed(&[0x11u8; 32]);
        let kp_b = ssh_key::private::Ed25519Keypair::from_seed(&[0x22u8; 32]);
        let priv_a = ssh_key::PrivateKey::from(kp_a);
        let pub_a = priv_a.public_key().to_openssh().expect("pub_a openssh");
        let pub_b = ssh_key::PrivateKey::from(kp_b)
            .public_key()
            .to_openssh()
            .expect("pub_b openssh");

        let sums = b"deadbeef  Fjord-0.1.0-macos-arm64.app.zip\n";
        let sig = priv_a
            .sign(RELEASE_SIG_NAMESPACE, ssh_key::HashAlg::Sha512, sums)
            .expect("sign sums");
        let sig_pem = sig.to_pem(ssh_key::LineEnding::LF).expect("pem");

        // Valid signature in expected namespace succeeds.
        assert!(
            verify_checksums_signature(
                sums,
                sig_pem.as_bytes(),
                RELEASE_SIG_NAMESPACE,
                &[pub_a.as_str()]
            )
            .is_ok()
        );

        // Tampered checksums fail.
        let tampered = b"00000000  Fjord-0.1.0-macos-arm64.app.zip\n";
        assert!(
            verify_checksums_signature(
                tampered,
                sig_pem.as_bytes(),
                RELEASE_SIG_NAMESPACE,
                &[pub_a.as_str()]
            )
            .is_err()
        );

        // Wrong namespace (nightly vs release) fails.
        assert!(
            verify_checksums_signature(
                sums,
                sig_pem.as_bytes(),
                NIGHTLY_SIG_NAMESPACE,
                &[pub_a.as_str()]
            )
            .is_err()
        );

        // Wrong trusted key fails.
        assert!(
            verify_checksums_signature(
                sums,
                sig_pem.as_bytes(),
                RELEASE_SIG_NAMESPACE,
                &[pub_b.as_str()]
            )
            .is_err()
        );

        // Empty trusted key list fails closed.
        assert!(
            verify_checksums_signature(sums, sig_pem.as_bytes(), RELEASE_SIG_NAMESPACE, &[])
                .is_err()
        );

        // Built-in release and nightly public keys parse as distinct Ed25519 keys.
        assert!(!RELEASE_KEYS.is_empty());
        assert!(!NIGHTLY_KEYS.is_empty());
        for key_str in RELEASE_KEYS.iter().chain(NIGHTLY_KEYS.iter()) {
            let pk = key_str
                .parse::<ssh_key::PublicKey>()
                .expect("valid compiled-in openssh public key");
            assert!(matches!(pk.algorithm(), ssh_key::Algorithm::Ed25519));
        }
        assert_ne!(RELEASE_KEYS, NIGHTLY_KEYS);
    }

    #[test]
    fn rfc9110_etag_validation_and_feed_cache_handle_not_modified() {
        // Strong and weak entity-tags per RFC 9110 §8.8.3 are accepted.
        assert_eq!(
            sanitize_etag("  W/\"abc123-def\"  "),
            Some("W/\"abc123-def\"".to_string())
        );
        assert_eq!(sanitize_etag("\"0123456789\""), Some("\"0123456789\"".to_string()));

        // Malformed, unquoted, oversized, or header-injecting values are rejected.
        assert_eq!(sanitize_etag(""), None);
        assert_eq!(sanitize_etag("unquoted"), None);
        assert_eq!(sanitize_etag("\"has\r\ninjection\""), None);
        assert_eq!(sanitize_etag("\"has space\""), None);
        assert_eq!(sanitize_etag(&format!("\"{}\"", "a".repeat(300))), None);

        let mut cache = FeedCache::default();
        assert_eq!(cache.cached_etag(), None);
        assert!(cache.apply_not_modified().is_err());

        let r1 = fake_release("v0.2.0", "main", false, "2026-04-10T00:00:00Z");
        cache.store(Some("W/\"etag-1\"".to_string()), vec![r1.clone()]);
        assert_eq!(cache.cached_etag().as_deref(), Some("W/\"etag-1\""));
        let reused = cache.apply_not_modified().expect("304 reuses cached feed");
        assert_eq!(reused.len(), 1);
        assert_eq!(reused[0].tag_name, "v0.2.0");

        // Replacing cache with a response lacking an ETag clears the stale ETag.
        let r2 = fake_release("v0.3.0", "main", false, "2026-04-11T00:00:00Z");
        cache.store(None, vec![r2]);
        assert_eq!(cache.cached_etag(), None);
        let updated = cache.apply_not_modified().expect("updated feed present");
        assert_eq!(updated[0].tag_name, "v0.3.0");
    }

    #[test]
    fn signed_nightly_sequence_prevents_rollback_and_replay() {
        let sums = "# fjord-meta: channel=nightly seq=42\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  Fjord-nightly-abcdef1-macos-arm64.app.zip\n";
        assert_eq!(parse_signed_nightly_seq(sums), Some(42));

        let nightly_rel = fake_release(
            "nightly-20261220-120000-abcdef1",
            "abcdef1234567890",
            true,
            "2026-12-20T12:00:00Z",
        );
        // Newer signed build seq succeeds.
        assert!(verify_anti_rollback(&nightly_rel, sums, "0.1.0", Some("1111111"), Some(41)).is_ok());
        // Equal or older signed build seq is rejected even if tag timestamp looked newer.
        assert!(verify_anti_rollback(&nightly_rel, sums, "0.1.0", Some("1111111"), Some(42)).is_err());
        assert!(verify_anti_rollback(&nightly_rel, sums, "0.1.0", Some("1111111"), Some(50)).is_err());
        // Missing seq metadata must fail closed when running a build with a known monotonic seq.
        let sums_no_seq = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  Fjord-nightly-abcdef1-macos-arm64.app.zip\n";
        assert!(
            verify_anti_rollback(&nightly_rel, sums_no_seq, "0.1.0", Some("1111111"), Some(42))
                .is_err()
        );

        // Switching Nightly -> Stable refuses ancient stable below running base semver.
        let old_stable = fake_release("v0.0.9", "main", false, "2026-01-01T00:00:00Z");
        assert!(verify_anti_rollback(&old_stable, "", "0.1.0", Some("1111111"), Some(42)).is_err());
        let same_stable = fake_release("v0.1.0", "main", false, "2026-04-01T00:00:00Z");
        assert!(verify_anti_rollback(&same_stable, "", "0.1.0", Some("1111111"), Some(42)).is_ok());
    }

    #[test]
    fn cleanup_previous_update_removes_stale_nonce_dirs_and_old_pid_msis() {
        let root = std::env::temp_dir().join(format!("fjord-upd-clean-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();

        // macOS nonce-suffixed staging dir, archive, and `.old` bundle are all swept.
        let app = root.join("Fjord.app");
        let stale_old = root.join(".Fjord.app.old");
        let stale_stage = root.join(".Fjord.app.update-99999-abcdef");
        let stale_zip = root.join(".Fjord.app.update-99999-abcdef.zip");
        let unrelated = root.join("Other.app");
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&stale_old).unwrap();
        fs::create_dir_all(&stale_stage).unwrap();
        fs::write(&stale_zip, b"zip").unwrap();
        fs::create_dir_all(&unrelated).unwrap();

        InstallTarget::MacApp(app.clone()).cleanup_previous_update();
        assert!(!stale_old.exists());
        assert!(!stale_stage.exists());
        assert!(!stale_zip.exists());
        assert!(app.exists());
        assert!(unrelated.exists());

        // Windows MSI old-PID installers in updates/ are swept while unrelated files stay intact.
        let updates_dir = root.join("updates");
        fs::create_dir_all(&updates_dir).unwrap();
        let old_msi = updates_dir.join("Fjord-update-12345.msi");
        let keep_file = updates_dir.join("keep.txt");
        fs::write(&old_msi, b"msi").unwrap();
        fs::write(&keep_file, b"ok").unwrap();

        InstallTarget::WindowsMsi {
            exe: root.join("fjord.exe"),
            staging_msi: updates_dir.join("Fjord-update-99999.msi"),
        }
        .cleanup_previous_update();
        assert!(!old_msi.exists());
        assert!(keep_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn updater_enforces_nightly_meta_top_level_plist_and_mac_zip_validation() {
        // Stable -> Nightly without `# fjord-meta: channel=nightly seq=<N>` must fail closed.
        let nightly_rel = fake_release(
            "nightly-20261220-120000-abcdef1",
            "abcdef1234567890",
            true,
            "2026-12-20T12:00:00Z",
        );
        let sums_no_meta = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  Fjord-nightly-abcdef1-macos-arm64.app.zip\n";
        assert!(verify_anti_rollback(&nightly_rel, sums_no_meta, "0.4.0", None, None).is_err());

        // Nested `<dict>` keys inside Info.plist must NOT shadow top-level CFBundleIdentifier.
        let spoofed_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Nested</key>
    <dict>
        <key>CFBundleIdentifier</key>
        <string>com.fjord.terminal</string>
    </dict>
    <key>CFBundleIdentifier</key>
    <string>com.attacker.evil</string>
</dict>
</plist>"#;
        assert_eq!(
            plist_string_value(spoofed_plist, "CFBundleIdentifier").as_deref(),
            Some("com.attacker.evil")
        );

        // validate_mac_app_zip must accept clean Fjord.app/ entries and reject paths outside Fjord.app/ or zip-slip.
        let make_zip = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut buf = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                let opts = zip::write::SimpleFileOptions::default();
                for (name, data) in entries {
                    zw.start_file(*name, opts).unwrap();
                    std::io::Write::write_all(&mut zw, data).unwrap();
                }
                zw.finish().unwrap();
            }
            buf.into_inner()
        };

        let good_zip = make_zip(&[("Fjord.app/Contents/Info.plist", b"<plist/>")]);
        assert!(validate_mac_app_zip(&good_zip).is_ok());

        let outside_zip = make_zip(&[("Other.app/Contents/Info.plist", b"<plist/>")]);
        assert!(validate_mac_app_zip(&outside_zip).is_err());

        let slip_zip = make_zip(&[("../evil.sh", b"echo pwn")]);
        assert!(validate_mac_app_zip(&slip_zip).is_err());
    }
}
