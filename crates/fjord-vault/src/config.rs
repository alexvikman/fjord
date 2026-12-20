//! Local-only machine configuration pointing to the user's chosen vault sync directory.
//!
//! Keeping the vault folder path per-machine allows macOS (e.g. `~/Library/Mobile Documents/...`
//! or `~/Dropbox/Fjord`) and Windows (e.g. `C:\Users\...\Dropbox\Fjord`) to sync the same
//! encrypted vault folder seamlessly.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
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
    /// Prompt for Touch ID (macOS) / Windows Hello (Windows) before reading the saved unlock key
    /// from the OS keychain on launch or after locking the vault.
    #[serde(default)]
    pub require_biometric_unlock: bool,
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
    /// Restore open local tabs, custom tab names, split layouts, and working directories on startup.
    #[serde(default = "default_true")]
    pub restore_session_on_startup: bool,
    /// Highlight inactive tabs when new output, bells, or completed commands arrive.
    #[serde(default = "default_true")]
    pub highlight_tab_activity: bool,
    #[serde(default = "default_true")]
    pub confirm_before_quit: bool,
    /// When `confirm_before_quit` is enabled, also prompt for idle local shell prompts
    /// instead of only warning for running commands and active SSH sessions.
    #[serde(default)]
    pub confirm_quit_always: bool,
    /// How the Option / Alt key behaves for printable keys: `"smart"`, `"always"`, or `"never"`.
    #[serde(default = "default_option_as_alt")]
    pub option_as_alt: String,
    /// Prompt before pasting multiline text or control characters into a terminal.
    #[serde(default = "default_true")]
    pub confirm_multiline_paste: bool,
    /// Automatically copy text to the clipboard when finishing a mouse drag selection.
    #[serde(default)]
    pub copy_on_select: bool,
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
    "slate".to_string()
}

fn default_color_scheme() -> String {
    "slate-dark".to_string()
}

fn default_font_size() -> f32 {
    12.5
}

fn default_line_height() -> f32 {
    1.25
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

fn default_option_as_alt() -> String {
    "smart".to_string()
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
            require_biometric_unlock: false,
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
            restore_session_on_startup: true,
            highlight_tab_activity: true,
            confirm_before_quit: true,
            confirm_quit_always: false,
            option_as_alt: default_option_as_alt(),
            confirm_multiline_paste: true,
            copy_on_select: false,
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
    /// Validate and clamp loaded configuration values so malformed or tampered `config.json`
    /// files cannot silently downgrade security policies or point `vault_dir` at `/` or `$HOME`.
    pub fn sanitize(&mut self) {
        if !self.font_size.is_finite() {
            self.font_size = default_font_size();
        } else {
            self.font_size = self.font_size.clamp(8.0, 48.0);
        }
        if !self.line_height.is_finite() {
            self.line_height = default_line_height();
        } else {
            self.line_height = self.line_height.clamp(0.8, 2.5);
        }
        self.scrollback_lines = self.scrollback_lines.clamp(100, 100_000);

        let policy_norm = self.host_key_policy.trim().to_ascii_lowercase();
        self.host_key_policy = match policy_norm.as_str() {
            "strict" => "strict".to_string(),
            "tofu" | "" => "tofu".to_string(),
            other => {
                tracing::warn!(policy = %other, "unrecognized host_key_policy in config.json; enforcing strict");
                "strict".to_string()
            }
        };

        let chan_norm = self.update_channel.trim().to_ascii_lowercase();
        self.update_channel = match chan_norm.as_str() {
            "nightly" => "nightly".to_string(),
            _ => "stable".to_string(),
        };

        let alt_norm = self.option_as_alt.trim().to_ascii_lowercase();
        self.option_as_alt = match alt_norm.as_str() {
            "always" | "never" => alt_norm,
            _ => default_option_as_alt(),
        };

        if let Some(ref mut user) = self.default_ssh_user {
            let clean: String = user
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .take(128)
                .collect();
            if clean.is_empty() {
                self.default_ssh_user = None;
            } else {
                *user = clean;
            }
        }

        {
            let raw = self.vault_dir.to_string_lossy();
            let trimmed = raw.trim();
            let expanded = expand_user_path(trimmed);
            let is_home = dirs::home_dir().is_some_and(|h| h == expanded);
            let is_root = expanded.parent().is_none();
            let has_parent_ref = expanded
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || trimmed.chars().any(|c| c.is_control())
                || !expanded.is_absolute()
                || is_home
                || is_root
                || has_parent_ref
            {
                tracing::warn!(vault_dir = %trimmed, "ignoring unsafe vault_dir in config.json");
                self.vault_dir = default_vault_dir();
            }
        }

        if self.keybindings.len() > 64 {
            let keep: std::collections::BTreeMap<String, String> = self
                .keybindings
                .iter()
                .take(64)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            self.keybindings = keep;
        }
    }

    /// Load local config from disk, returning defaults if none exists yet.
    pub fn load() -> Self {
        let path = config_file_path();
        let bytes = match read_bounded_regular_file(&path, MAX_CONFIG_BYTES) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                tracing::warn!(?path, "failed to read config.json ({err}); falling back to defaults");
                return Self::default();
            }
        };
        match serde_json::from_slice::<Self>(&bytes) {
            Ok(mut cfg) => {
                cfg.sanitize();
                cfg
            }
            Err(err) => {
                tracing::warn!(?path, "failed to parse config.json ({err}); falling back to defaults");
                Self::default()
            }
        }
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
/// Checks `symlink_metadata`, opens the file with `O_NOFOLLOW | O_NONBLOCK` (Unix) or
/// `FILE_FLAG_OPEN_REPARSE_POINT` (Windows), verifies the opened descriptor's metadata (including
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

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) on Darwin/BSD.
        opts.custom_flags(0x0100 | 0x0004);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x0800) on Linux x86_64/aarch64.
        #[cfg(target_arch = "aarch64")]
        opts.custom_flags(0x10000 | 0x0800);
        #[cfg(not(target_arch = "aarch64"))]
        opts.custom_flags(0x20000 | 0x0800);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000).
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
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
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(VaultError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing symlinked parent directory",
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
        }
        Err(err) => return Err(VaultError::Io(err)),
    }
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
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

/// Path to the local machine's saved window geometry & session layout file.
pub fn window_state_file_path() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Fjord")
        .join("window_state.json")
}

/// Atomically write private local state (`0o600` on Unix, symlink-refusing) to `dest`.
pub fn write_private_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    atomic_write_private(dest, bytes)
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
    if fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
}

#[cfg(not(unix))]
pub(crate) fn set_dir_permissions(_path: &Path) {}
