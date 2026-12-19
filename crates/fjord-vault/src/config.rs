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
}

fn default_true() -> bool {
    true
}

impl Default for LocalAppConfig {
    fn default() -> Self {
        Self {
            vault_dir: default_vault_dir(),
            remember_in_keychain: true,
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

/// Expand leading `~` to the user's home directory for convenient sync-folder entry.
pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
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
