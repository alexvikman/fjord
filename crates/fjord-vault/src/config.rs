//! Local-only machine configuration pointing to the user's chosen vault sync directory.
//!
//! Keeping the vault folder path per-machine allows macOS (e.g. `~/Library/Mobile Documents/...`
//! or `~/Dropbox/Fjord`) and Windows (e.g. `C:\Users\...\Dropbox\Fjord`) to sync the same
//! encrypted vault folder seamlessly.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::VaultError;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Local non-synced configuration stored under the OS config directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAppConfig {
    pub vault_dir: PathBuf,
    #[serde(default = "default_true")]
    pub remember_in_keychain: bool,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default = "default_ui_theme")]
    pub ui_theme: String,
    #[serde(default = "default_color_scheme")]
    pub color_scheme: String,
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    #[serde(default)]
    pub font_family: Option<String>,
    #[serde(default = "default_line_height")]
    pub line_height: f32,
    #[serde(default = "default_font_weight")]
    pub font_weight: String,
    #[serde(default)]
    pub font_ligatures: bool,
    #[serde(default = "default_scrollback_lines")]
    pub scrollback_lines: usize,
    /// Inherit the active terminal's working directory when opening a new local tab or split pane.
    #[serde(default = "default_true")]
    pub open_new_tab_in_cwd: bool,
    /// Highlight inactive tabs when new output, bells, or completed commands arrive.
    #[serde(default = "default_true")]
    pub highlight_tab_activity: bool,
    #[serde(default = "default_true")]
    pub confirm_before_quit: bool,
    /// Prompt before pasting multiline text or control characters into a terminal.
    #[serde(default = "default_true")]
    pub confirm_multiline_paste: bool,
    /// Enable macOS Secure Keyboard Entry (`EnableSecureEventInput`) while Fjord is active.
    #[serde(default)]
    pub secure_keyboard_entry: bool,
    /// Auto-lock the encrypted vault after this many minutes of inactivity (`0` disables auto-lock).
    #[serde(default = "default_vault_auto_lock_mins")]
    pub vault_auto_lock_mins: u16,
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
    #[serde(default = "default_host_key_policy")]
    pub host_key_policy: String,
    #[serde(default)]
    pub default_ssh_user: Option<String>,
    /// SSH keepalive interval in seconds (`0` disables keepalives).
    #[serde(default = "default_ssh_keepalive_secs")]
    pub ssh_keepalive_secs: u16,
    /// Custom user keybinding overrides (`action_id -> GPUI keystroke string`).
    #[serde(default)]
    pub keybindings: BTreeMap<String, String>,
    /// Update channel (`"stable"` or `"nightly"`).
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    /// Automatically check GitHub Releases for updates in the background on startup.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
}

fn default_true() -> bool {
    true
}

fn default_ui_theme() -> String {
    "minimal".to_string()
}

fn default_color_scheme() -> String {
    "pitch-black".to_string()
}

fn default_font_size() -> f32 {
    13.0
}

fn default_line_height() -> f32 {
    1.0
}

fn default_font_weight() -> String {
    "normal".to_string()
}

fn default_scrollback_lines() -> usize {
    10_000
}

fn default_cursor_style() -> String {
    "block".to_string()
}

fn default_host_key_policy() -> String {
    "tofu".to_string()
}

fn default_ssh_keepalive_secs() -> u16 {
    30
}

fn default_vault_auto_lock_mins() -> u16 {
    30
}

fn default_update_channel() -> String {
    if option_env!("FJORD_NIGHTLY_COMMIT")
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        "nightly".to_string()
    } else {
        "stable".to_string()
    }
}

impl Default for LocalAppConfig {
    fn default() -> Self {
        Self {
            vault_dir: default_vault_dir(),
            remember_in_keychain: true,
            onboarding_completed: false,
            ui_theme: default_ui_theme(),
            color_scheme: default_color_scheme(),
            font_size: default_font_size(),
            font_family: None,
            line_height: default_line_height(),
            font_weight: default_font_weight(),
            font_ligatures: false,
            scrollback_lines: default_scrollback_lines(),
            open_new_tab_in_cwd: true,
            highlight_tab_activity: true,
            confirm_before_quit: true,
            confirm_multiline_paste: true,
            secure_keyboard_entry: false,
            vault_auto_lock_mins: default_vault_auto_lock_mins(),
            cursor_style: default_cursor_style(),
            host_key_policy: default_host_key_policy(),
            default_ssh_user: None,
            ssh_keepalive_secs: default_ssh_keepalive_secs(),
            keybindings: BTreeMap::new(),
            update_channel: default_update_channel(),
            auto_check_updates: true,
        }
    }
}

impl LocalAppConfig {
    /// Load local config from disk, returning defaults if none exists yet.
    pub fn load() -> Self {
        let path = config_file_path();
        let Ok(bytes) = read_bounded_regular_file(&path, MAX_CONFIG_BYTES) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    /// Persist local config atomically with private (`0o600`) permissions to the OS config directory.
    pub fn save(&self) -> Result<(), VaultError> {
        let path = config_file_path();
        let json = serde_json::to_vec_pretty(self)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(&path, &json)
    }
}

/// Safely read a regular file with an upper byte limit while refusing symlinks and special files.
///
/// Checks `symlink_metadata`, opens the file, verifies the opened descriptor's metadata (including
/// device+inode equality on Unix to defend against symlink TOCTOU swaps), and reads at most
/// `max_bytes` bytes so oversized or infinite files (e.g., `/dev/zero`) can never cause OOM.
pub fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, io::Error> {
    let lmeta = fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to read symlink or non-regular file",
        ));
    }
    if lmeta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }

    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened target is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file identity changed while opening (possible symlink race)",
            ));
        }
    }
    if fmeta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }

    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

/// Write `bytes` to a newly created `0o600` sibling temp file (`create_new`), fsync, and atomically rename.
pub(crate) fn atomic_write_private(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = dest
        .parent()
        .ok_or_else(|| VaultError::Io(io::Error::other("missing parent directory")))?;
    fs::create_dir_all(parent)?;
    set_dir_permissions(parent);

    // Refuse to replace a pre-planted symlink at the destination path.
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(VaultError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write over a symlink",
        )));
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("fjord"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res: io::Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }
    set_file_permissions(dest);
    Ok(())
}

/// Default OS-local vault path when the user hasn't picked a custom sync folder yet.
pub fn default_vault_dir() -> PathBuf {
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Fjord")
        .join("vault")
}

/// Path to the local machine's Fjord config file.
pub fn config_file_path() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Fjord")
        .join("config.json")
}

/// Directory where users can drop custom JSON terminal color scheme files (`*.json`).
pub fn custom_themes_dir() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Fjord")
        .join("themes")
}

/// Expand leading `~` to the user's home directory for convenient sync-folder entry.
pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~"
        && let Some(home) = dirs::home_dir() {
            return home;
        }
    PathBuf::from(trimmed)
}

#[cfg(unix)]
pub(crate) fn set_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub(crate) fn set_dir_permissions(_path: &Path) {}

#[cfg(unix)]
pub(crate) fn set_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub(crate) fn set_file_permissions(_path: &Path) {}
