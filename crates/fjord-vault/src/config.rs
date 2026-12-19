//! Local-only machine configuration pointing to the user's chosen vault sync directory.
//!
//! Keeping the vault folder path per-machine allows macOS (e.g. `~/Library/Mobile Documents/...`
//! or `~/Dropbox/Fjord`) and Windows (e.g. `C:\Users\...\Dropbox\Fjord`) to sync the same
//! encrypted vault folder seamlessly.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::VaultError;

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
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
    #[serde(default = "default_host_key_policy")]
    pub host_key_policy: String,
    #[serde(default)]
    pub default_ssh_user: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_ui_theme() -> String {
    "standard".to_string()
}

fn default_color_scheme() -> String {
    "fjord-dark".to_string()
}

fn default_font_size() -> f32 {
    13.5
}

fn default_cursor_style() -> String {
    "block".to_string()
}

fn default_host_key_policy() -> String {
    "tofu".to_string()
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
            cursor_style: default_cursor_style(),
            host_key_policy: default_host_key_policy(),
            default_ssh_user: None,
        }
    }
}

impl LocalAppConfig {
    /// Load local config from disk, returning defaults if none exists yet.
    pub fn load() -> Self {
        let path = config_file_path();
        let Ok(contents) = fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&contents).unwrap_or_default()
    }

    /// Persist local config atomically to the OS config directory.
    pub fn save(&self) -> Result<(), VaultError> {
        let path = config_file_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            set_dir_permissions(parent);
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        fs::write(&path, json)?;
        set_file_permissions(&path);
        Ok(())
    }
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
