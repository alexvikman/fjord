//! Built-in Fjord updater supporting Stable (`vX.Y.Z`) and Nightly (`nightly`) channels.
//!
//! Fetches GitHub Releases over HTTPS, verifies downloaded packages against the release's
//! `SHA256SUMS.txt` before touching disk, and applies in-place upgrades for macOS `.app`
//! bundles, Windows `.msi` installs, and portable Windows `.zip` folders.

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// GitHub repository serving Fjord releases.
pub const REPOSITORY: &str = "alexvikman/fjord";
const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;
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
        self.tag_name == "nightly"
    }

    pub fn nightly_short_sha(&self) -> Option<String> {
        short_sha(&self.target_commitish)
    }

    /// Asset version token used in filenames: `"nightly"` or `"0.1.0"`.
    pub fn asset_version(&self) -> &str {
        if self.is_nightly() {
            "nightly"
        } else {
            parse_semver_tag(&self.tag_name).unwrap_or(&self.tag_name)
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
            self.asset_version().to_string()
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
                // Switching from Nightly back to Stable offers the latest Stable release.
                if running_short.is_some() {
                    return true;
                }
                is_newer_semver(self.asset_version(), running_semver)
            }
            UpdateChannel::Nightly => {
                if self.is_nightly() {
                    match (self.nightly_short_sha(), running_short) {
                        (Some(avail), Some(running)) => avail != running,
                        (Some(_), None) => true,
                        (None, None) => true,
                        (None, Some(_)) => false,
                    }
                } else {
                    is_newer_semver(self.asset_version(), running_semver)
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
    Available(Box<ReleaseInfo>),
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
        #[cfg(target_os = "macos")]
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
                let cache_base = dirs::cache_dir()
                    .or_else(dirs::data_local_dir)
                    .unwrap_or_else(std::env::temp_dir);
                let staging_msi = cache_base
                    .join("Fjord")
                    .join("updates")
                    .join("Fjord-update.msi");
                Some(Self::WindowsMsi { exe, staging_msi })
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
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

    /// Remove leftover `.old` / staging artifacts left behind after a previous self-update.
    pub fn cleanup_previous_update(&self) {
        match self {
            Self::MacApp(app) => {
                if let Ok(old) = sibling_hidden(app, "old") {
                    let _ = fs::remove_dir_all(old);
                }
                if let Ok(staging) = sibling_hidden(app, "update") {
                    let _ = fs::remove_dir_all(staging);
                }
                if let Ok(zip_tmp) = sibling_hidden(app, "update.zip") {
                    let _ = fs::remove_file(zip_tmp);
                }
            }
            Self::WindowsPortableExe(exe) => {
                if let Ok(old) = sibling_hidden(exe, "old") {
                    let _ = fs::remove_file(old);
                }
            }
            Self::WindowsMsi { staging_msi, .. } => {
                let _ = fs::remove_file(staging_msi);
            }
        }
    }

    /// Apply a SHA-256-verified update package to this install target.
    pub fn install_verified_package(&self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::MacApp(app) => install_mac_app(app, bytes),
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

/// Validate that a download URL uses HTTPS and points to an allowlisted GitHub host.
pub fn validate_download_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .context("refusing non-HTTPS update URL")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        bail!("refusing update URL with userinfo");
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if ALLOWED_DOWNLOAD_HOSTS.contains(&host.as_str()) {
        Ok(())
    } else {
        bail!("refusing update download from untrusted host '{host}'")
    }
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(concat!("Fjord/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn http_get_bounded(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>> {
    validate_download_url(url)?;
    let response = agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .with_context(|| format!("HTTP request failed for {url}"))?;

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

/// Select the best candidate release from a GitHub Releases list for `channel`.
pub fn select_release_for_channel(
    releases: &[ReleaseInfo],
    channel: UpdateChannel,
) -> Option<ReleaseInfo> {
    let stable = releases
        .iter()
        .filter(|r| !r.draft && !r.prerelease && parse_semver_tag(&r.tag_name).is_some())
        .max_by_key(|r| semver_tuple(r.asset_version()))
        .cloned();

    if channel == UpdateChannel::Stable {
        return stable;
    }

    let nightly = releases
        .iter()
        .find(|r| !r.draft && r.is_nightly())
        .cloned();

    // Nightly always tracks the rolling `nightly` release (from `main`), regardless of
    // `published_at`, because GitHub keeps `published_at` frozen across in-place edits and
    // manually approved stable releases must never downgrade Nightly users. Fall back to
    // the latest stable release only if no `nightly` release exists yet.
    nightly.or(stable)
}

/// Query GitHub Releases for an update on `channel`.
pub fn check_for_update(channel: UpdateChannel) -> Result<Option<ReleaseInfo>> {
    let agent = http_agent();
    let url = format!("https://api.github.com/repos/{REPOSITORY}/releases?per_page=30");
    let body = http_get_bounded(&agent, &url, MAX_FEED_BYTES, |_, _| {})?;
    let releases: Vec<ReleaseInfo> =
        serde_json::from_slice(&body).context("failed to parse GitHub Releases response")?;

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
    target.install_verified_package(&pkg_bytes)?;
    on_progress(1.0);
    Ok(())
}

/// Open a release URL in the user's default web browser (used for dev/uninstalled builds).
pub fn open_release_url(url: &str) {
    if validate_download_url(url).is_err() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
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
        fs::create_dir_all(parent)?;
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

fn install_mac_app(app: &Path, zip_bytes: &[u8]) -> Result<()> {
    let staging = sibling_hidden(app, "update")?;
    let old = sibling_hidden(app, "old")?;
    let archive = sibling_hidden(app, "update.zip")?;

    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&old);
    let _ = fs::remove_file(&archive);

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
    if !new_app.is_dir() {
        let _ = fs::remove_dir_all(&staging);
        bail!("update archive did not contain Fjord.app");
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
const WINDOWS_ZIP_ALLOWLIST: &[&str] = &["fjord.exe", "README.md", "LICENSE"];

fn install_windows_portable_zip(exe: &Path, zip_bytes: &[u8]) -> Result<()> {
    let dir = exe.parent().context("fjord.exe has no parent directory")?;
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .context("failed to open Windows update archive")?;

    let mut extracted: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .context("failed to read entry in Windows update archive")?;
        if entry.is_dir() {
            continue;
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
        let cap = (entry.size() as usize).min(MAX_PACKAGE_BYTES);
        let mut buf = Vec::with_capacity(cap);
        entry
            .take((MAX_PACKAGE_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_PACKAGE_BYTES {
            bail!("archive entry {allowed} exceeds size limit");
        }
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
            let _ = fs::remove_file(&dest);
            fs::rename(&tmp, &dest)?;
        }
    }
    Ok(())
}

fn stage_windows_msi(staging_msi: &Path, msi_bytes: &[u8]) -> Result<()> {
    write_private_file(staging_msi, msi_bytes)
}

#[cfg(target_os = "windows")]
fn launch_windows_msi_upgrade(exe: &Path, staging_msi: &Path) -> Result<()> {
    // Spawn a detached PowerShell helper that waits for our PID to exit, runs the MSI upgrade
    // with passive progress UI, and relaunches Fjord once Windows Installer finishes.
    let pid = std::process::id();
    let msi_str = staging_msi.to_string_lossy().replace('\'', "''");
    let exe_str = exe.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         Wait-Process -Id {pid} -Timeout 30; \
         $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i','\"{msi_str}\"','/passive','/norestart' -Wait -PassThru; \
         if ($p -and $p.ExitCode -eq 0 -and (Test-Path '{exe_str}')) {{ Start-Process -FilePath '{exe_str}' }}"
    );
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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
        let stable_020 = fake_release("v0.2.0", "main", false, "2026-12-21T12:00:00Z");
        // Rolling nightly keeps its original published_at when updated in-place on GitHub.
        let nightly_rolling = fake_release(
            "nightly",
            "8878c1501f0468e8facf14cc53a8eeb0abe00f82",
            true,
            "2026-12-20T10:29:58Z",
        );

        let releases = vec![
            stable_010.clone(),
            stable_020.clone(),
            nightly_rolling.clone(),
        ];

        // Stable always picks highest semver tag.
        let picked_stable =
            select_release_for_channel(&releases, UpdateChannel::Stable).expect("stable");
        assert_eq!(picked_stable.tag_name, "v0.2.0");

        // Nightly always picks the rolling `nightly` release even when stable has a newer published_at.
        let picked_nightly =
            select_release_for_channel(&releases, UpdateChannel::Nightly).expect("nightly");
        assert_eq!(picked_nightly.tag_name, "nightly");
        assert_eq!(
            picked_nightly.nightly_short_sha().as_deref(),
            Some("8878c15")
        );

        // Nightly falls back to latest stable only if no `nightly` release exists.
        let stable_only = vec![stable_010, stable_020];
        let fallback =
            select_release_for_channel(&stable_only, UpdateChannel::Nightly).expect("fallback");
        assert_eq!(fallback.tag_name, "v0.2.0");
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
}
