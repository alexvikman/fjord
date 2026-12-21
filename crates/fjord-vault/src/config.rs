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

use crate::{OsProfile, VaultError, VaultSettings, current_os_id};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Current local `config.json` schema version.
///
/// Bump this only when an existing field changes shape in a way that requires a dedicated
/// transformation step in `migrate_config_value`. Purely additive fields with `#[serde(default)]`
/// do not require a version bump and remain forward- and backward-compatible across Stable/Nightly.
pub const CURRENT_CONFIG_VERSION: u32 = 1;

/// Non-fatal outcome reported when loading `config.json` required migration or recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLoadNotice {
    /// Config was automatically migrated from an older schema version (backup preserved).
    Migrated {
        from_version: u32,
        to_version: u32,
        backup_path: Option<PathBuf>,
    },
    /// Config was written by a newer Fjord release; a backup was preserved before continuing.
    NewerVersion {
        file_version: u32,
        supported_version: u32,
        backup_path: Option<PathBuf>,
    },
    /// Config could not be parsed; a backup was preserved and safe defaults were loaded.
    RecoveredCorrupt {
        backup_path: Option<PathBuf>,
        reason: String,
    },
}

/// Loaded `LocalAppConfig` paired with an optional migration or recovery notice.
#[derive(Debug, Clone)]
pub struct ConfigLoadResult {
    pub config: LocalAppConfig,
    pub notice: Option<ConfigLoadNotice>,
}

/// Local non-synced configuration stored under the OS config directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAppConfig {
    /// Schema version for local `config.json` migrations.
    #[serde(default = "default_config_version")]
    pub config_version: u32,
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
    /// Optional UI theme override for SFTP File Browser tabs (`None` = match Main Window theme).
    #[serde(default)]
    pub sftp_theme: Option<String>,
    /// Date display format in the SFTP file browser: `"readable"` (`21 Dec 2026 at 14:01`)
    /// or `"iso"` (`2026-12-21 14:01`).
    #[serde(default = "default_sftp_date_format")]
    pub sftp_date_format: String,
    /// Sort folders before files in SFTP file lists (`false` = sort folders and files together).
    #[serde(default)]
    pub sftp_folders_first: bool,
    /// Show the Size column in SFTP file panes.
    #[serde(default = "default_true")]
    pub sftp_col_size: bool,
    /// Show the Date column in SFTP file panes.
    #[serde(default = "default_true")]
    pub sftp_col_date: bool,
    /// Show the Kind column in SFTP file panes.
    #[serde(default)]
    pub sftp_col_kind: bool,
    /// Show the Permissions column in SFTP file panes.
    #[serde(default)]
    pub sftp_col_permissions: bool,
    /// Optional UI theme override for Settings (`None` = match Main Window theme).
    #[serde(default)]
    pub settings_theme: Option<String>,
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
    /// Timestamp (`updated_at` millis) of the last encrypted `settings.fjord` synced to or from this machine.
    #[serde(default)]
    pub last_synced_settings_at: u64,
    /// Stable per-machine UUID identifying this computer's encrypted backup in `devices/<id>.fjord`.
    #[serde(default = "Uuid::new_v4")]
    pub device_id: Uuid,
    /// Human-readable label for this machine shown in Settings → Vault & Sync → Synced Devices.
    #[serde(default = "default_device_name")]
    pub device_name: String,
    /// Timestamp (`updated_at` millis) of the last encrypted `os/<os>.fjord` synced to or from this machine.
    #[serde(default)]
    pub last_synced_os_at: u64,
}

/// Persisted display & sorting preferences for SFTP file panes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpViewPrefs {
    /// `"readable"` (`21 Dec 2026 at 14:01`) or `"iso"` (`2026-12-21 14:01`).
    pub date_format: String,
    /// When `true`, directories always appear above regular files; when `false`, all entries sort together.
    pub folders_first: bool,
    pub show_size: bool,
    pub show_date: bool,
    pub show_kind: bool,
    pub show_permissions: bool,
}

impl Default for SftpViewPrefs {
    fn default() -> Self {
        Self {
            date_format: default_sftp_date_format(),
            folders_first: false,
            show_size: true,
            show_date: true,
            show_kind: false,
            show_permissions: false,
        }
    }
}

fn default_sftp_date_format() -> String {
    "readable".to_string()
}

fn default_device_name() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "ComputerName"])
            .output()
            && out.status.success()
        {
            let raw = String::from_utf8_lossy(&out.stdout);
            let clean: String = raw.chars().filter(|c| !c.is_control()).take(64).collect();
            let trimmed = clean.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(raw) = std::env::var(var) {
            let clean: String = raw
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let trimmed = clean.trim().trim_end_matches(".local").to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    match current_os_id() {
        "macos" => "Mac".to_string(),
        "windows" => "Windows PC".to_string(),
        _ => "Linux Machine".to_string(),
    }
}

fn default_config_version() -> u32 {
    CURRENT_CONFIG_VERSION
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
            config_version: CURRENT_CONFIG_VERSION,
            vault_dir: default_vault_dir(),
            remember_in_keychain: true,
            require_biometric_unlock: false,
            onboarding_completed: false,
            ui_theme: default_ui_theme(),
            color_scheme: default_color_scheme(),
            sftp_theme: None,
            sftp_date_format: default_sftp_date_format(),
            sftp_folders_first: false,
            sftp_col_size: true,
            sftp_col_date: true,
            sftp_col_kind: false,
            sftp_col_permissions: false,
            settings_theme: None,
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
            last_synced_settings_at: 0,
            device_id: Uuid::new_v4(),
            device_name: default_device_name(),
            last_synced_os_at: 0,
        }
    }
}

impl LocalAppConfig {
    /// Extract the persisted SFTP file browser display and sorting preferences.
    pub fn sftp_view_prefs(&self) -> SftpViewPrefs {
        SftpViewPrefs {
            date_format: self.sftp_date_format.clone(),
            folders_first: self.sftp_folders_first,
            show_size: self.sftp_col_size,
            show_date: self.sftp_col_date,
            show_kind: self.sftp_col_kind,
            show_permissions: self.sftp_col_permissions,
        }
    }

    /// Apply updated SFTP file browser display and sorting preferences onto this config.
    pub fn apply_sftp_view_prefs(&mut self, prefs: &SftpViewPrefs) {
        self.sftp_date_format = match prefs.date_format.as_str() {
            "iso" => "iso".to_string(),
            _ => default_sftp_date_format(),
        };
        self.sftp_folders_first = prefs.folders_first;
        self.sftp_col_size = prefs.show_size;
        self.sftp_col_date = prefs.show_date;
        self.sftp_col_kind = prefs.show_kind;
        self.sftp_col_permissions = prefs.show_permissions;
    }

    /// Build a synced `VaultSettings` payload from this machine's cross-platform preferences.
    pub fn to_vault_settings(&self) -> VaultSettings {
        VaultSettings {
            font_size: self.font_size.clamp(8.0, 48.0),
            line_height: self.line_height.clamp(1.0, 1.8),
            font_weight: self.font_weight.clone(),
            font_ligatures: self.font_ligatures,
            scrollback_lines: self.scrollback_lines.clamp(500, 100_000),
            default_username: self.default_ssh_user.clone(),
            ui_theme: self.ui_theme.clone(),
            color_scheme: self.color_scheme.clone(),
            sftp_theme: self.sftp_theme.clone(),
            settings_theme: self.settings_theme.clone(),
            sftp_date_format: self.sftp_date_format.clone(),
            sftp_folders_first: self.sftp_folders_first,
            sftp_col_size: self.sftp_col_size,
            sftp_col_date: self.sftp_col_date,
            sftp_col_kind: self.sftp_col_kind,
            sftp_col_permissions: self.sftp_col_permissions,
            sftp_prefs_synced: true,
            open_new_tab_in_cwd: self.open_new_tab_in_cwd,
            restore_session_on_startup: self.restore_session_on_startup,
            highlight_tab_activity: self.highlight_tab_activity,
            confirm_before_quit: self.confirm_before_quit,
            confirm_quit_always: self.confirm_quit_always,
            confirm_multiline_paste: self.confirm_multiline_paste,
            copy_on_select: self.copy_on_select,
            host_key_policy: self.host_key_policy.clone(),
            ssh_keepalive_secs: self.ssh_keepalive_secs,
            vault_auto_lock_mins: self.vault_auto_lock_mins,
            update_channel: self.update_channel.clone(),
            auto_check_updates: self.auto_check_updates,
            extended_prefs_synced: true,
            cursor_style: self.cursor_style.clone(),
            updated_at: 0,
        }
    }

    /// Build this OS's encrypted per-OS profile (`os/<os>.fjord`).
    pub fn to_os_profile(&self) -> OsProfile {
        OsProfile {
            os: current_os_id().to_string(),
            font_family: self.font_family.clone(),
            font_size: self.font_size.clamp(8.0, 48.0),
            keybindings: self.keybindings.clone(),
            option_as_alt: self.option_as_alt.clone(),
            secure_keyboard_entry: self.secure_keyboard_entry,
            require_biometric_unlock: self.require_biometric_unlock,
            updated_at: 0,
        }
    }

    /// Pull newer synced global preferences from an unlocked vault's `settings.fjord`.
    ///
    /// Returns `true` if newer settings were applied (and `last_synced_settings_at` advanced).
    /// Note: `font_size` is now owned per-OS by `OsProfile` once `os/<os>.fjord` exists; it is
    /// only pulled from global `settings.fjord` if this machine has not yet synced an `OsProfile`.
    pub fn merge_vault_settings(&mut self, vs: &VaultSettings) -> bool {
        if vs.updated_at == 0 || vs.updated_at <= self.last_synced_settings_at {
            return false;
        }
        self.ui_theme = vs.ui_theme.clone();
        self.color_scheme = vs.color_scheme.clone();
        if self.last_synced_os_at == 0 {
            self.font_size = vs.font_size;
        }
        self.line_height = vs.line_height;
        self.font_weight = vs.font_weight.clone();
        self.font_ligatures = vs.font_ligatures;
        self.scrollback_lines = vs.scrollback_lines;
        self.cursor_style = vs.cursor_style.clone();
        self.default_ssh_user = vs.default_username.clone();
        if vs.sftp_prefs_synced {
            self.sftp_theme = vs.sftp_theme.clone();
            self.settings_theme = vs.settings_theme.clone();
            self.sftp_date_format = vs.sftp_date_format.clone();
            self.sftp_folders_first = vs.sftp_folders_first;
            self.sftp_col_size = vs.sftp_col_size;
            self.sftp_col_date = vs.sftp_col_date;
            self.sftp_col_kind = vs.sftp_col_kind;
            self.sftp_col_permissions = vs.sftp_col_permissions;
        }
        if vs.extended_prefs_synced {
            self.open_new_tab_in_cwd = vs.open_new_tab_in_cwd;
            self.restore_session_on_startup = vs.restore_session_on_startup;
            self.highlight_tab_activity = vs.highlight_tab_activity;
            self.confirm_before_quit = vs.confirm_before_quit;
            self.confirm_quit_always = vs.confirm_quit_always;
            self.confirm_multiline_paste = vs.confirm_multiline_paste;
            self.copy_on_select = vs.copy_on_select;
            self.host_key_policy = vs.host_key_policy.clone();
            self.ssh_keepalive_secs = vs.ssh_keepalive_secs;
            self.vault_auto_lock_mins = vs.vault_auto_lock_mins;
            self.update_channel = vs.update_channel.clone();
            self.auto_check_updates = vs.auto_check_updates;
        }
        self.last_synced_settings_at = vs.updated_at;
        self.sanitize();
        true
    }

    /// Pull newer OS-specific settings (keybindings, font family/size, OS flags) from `os/<os>.fjord`.
    /// Never applies a profile targeting a different OS.
    pub fn merge_os_profile(&mut self, prof: &OsProfile) -> bool {
        if prof.os != current_os_id()
            || prof.updated_at == 0
            || prof.updated_at <= self.last_synced_os_at
        {
            return false;
        }
        self.font_family = prof.font_family.clone();
        self.font_size = prof.font_size;
        self.keybindings = prof.keybindings.clone();
        self.option_as_alt = prof.option_as_alt.clone();
        self.secure_keyboard_entry = prof.secure_keyboard_entry;
        self.require_biometric_unlock = prof.require_biometric_unlock;
        self.last_synced_os_at = prof.updated_at;
        self.sanitize();
        true
    }

    /// True if `settings.fjord` predates synced per-surface themes / SFTP prefs / extended prefs
    /// while this machine has customized local preferences to backfill once.
    pub fn needs_sftp_prefs_backfill(&self, vs: &VaultSettings) -> bool {
        (!vs.sftp_prefs_synced
            && (self.sftp_theme.is_some()
                || self.settings_theme.is_some()
                || self.sftp_date_format != "readable"
                || self.sftp_folders_first
                || !self.sftp_col_size
                || !self.sftp_col_date
                || self.sftp_col_kind
                || self.sftp_col_permissions))
            || !vs.extended_prefs_synced
    }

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

        if let Some(ref mut sftp_t) = self.sftp_theme {
            let clean = sftp_t.trim().to_ascii_lowercase();
            if clean.is_empty() || clean.len() > 32 {
                self.sftp_theme = None;
            } else {
                *sftp_t = clean;
            }
        }
        let date_fmt_norm = self.sftp_date_format.trim().to_ascii_lowercase();
        self.sftp_date_format = match date_fmt_norm.as_str() {
            "iso" => "iso".to_string(),
            _ => default_sftp_date_format(),
        };
        if let Some(ref mut settings_t) = self.settings_theme {
            let clean = settings_t.trim().to_ascii_lowercase();
            if clean.is_empty() || clean.len() > 32 {
                self.settings_theme = None;
            } else {
                *settings_t = clean;
            }
        }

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
        Self::load_with_report().config
    }

    /// Load local config from disk along with any migration or recovery notice.
    pub fn load_with_report() -> ConfigLoadResult {
        let path = config_file_path();
        Self::load_from_path_with_report(&path)
    }

    /// Load local config from an explicit path, running schema migrations and preserving a
    /// private (`0o600`) backup before any upgrade, downgrade, or corrupt-file recovery.
    pub fn load_from_path_with_report(path: &Path) -> ConfigLoadResult {
        Self::load_from_path_for_version(path, CURRENT_CONFIG_VERSION)
    }

    fn load_from_path_for_version(path: &Path, target_version: u32) -> ConfigLoadResult {
        let bytes = match read_bounded_regular_file(path, MAX_CONFIG_BYTES) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return ConfigLoadResult {
                    config: Self::default(),
                    notice: None,
                };
            }
            Err(err) => {
                tracing::warn!(
                    ?path,
                    "failed to read config.json ({err}); falling back to defaults"
                );
                return ConfigLoadResult {
                    config: Self::default(),
                    notice: Some(ConfigLoadNotice::RecoveredCorrupt {
                        backup_path: None,
                        reason: err.to_string(),
                    }),
                };
            }
        };

        let raw = match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                let backup_path = write_config_backup(path, "corrupt", &bytes);
                tracing::warn!(
                    ?path,
                    ?backup_path,
                    "config.json root is not a JSON object; backed up and falling back to defaults"
                );
                return ConfigLoadResult {
                    config: Self::default(),
                    notice: Some(ConfigLoadNotice::RecoveredCorrupt {
                        backup_path,
                        reason: "config.json root must be a JSON object".to_string(),
                    }),
                };
            }
            Err(err) => {
                let backup_path = write_config_backup(path, "corrupt", &bytes);
                tracing::warn!(
                    ?path,
                    ?backup_path,
                    "failed to parse config.json ({err}); backed up and falling back to defaults"
                );
                return ConfigLoadResult {
                    config: Self::default(),
                    notice: Some(ConfigLoadNotice::RecoveredCorrupt {
                        backup_path,
                        reason: err.to_string(),
                    }),
                };
            }
        };

        // Legacy files written before `config_version` existed are schema v1.
        let file_version = raw
            .get("config_version")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(1);

        if file_version > target_version {
            let backup_path = write_config_backup(path, &format!("v{file_version}"), &bytes);
            tracing::warn!(
                ?path,
                file_version,
                supported_version = target_version,
                ?backup_path,
                "config.json was written by a newer Fjord schema; preserving backup and loading best-effort"
            );
            let mut cfg = serde_json::from_value::<Self>(raw).unwrap_or_default();
            cfg.config_version = target_version;
            cfg.sanitize();
            return ConfigLoadResult {
                config: cfg,
                notice: Some(ConfigLoadNotice::NewerVersion {
                    file_version,
                    supported_version: target_version,
                    backup_path,
                }),
            };
        }

        if file_version < target_version {
            let backup_path = write_config_backup(path, &format!("v{file_version}"), &bytes);
            match migrate_config_value(raw, file_version, target_version)
                .and_then(|migrated| {
                    serde_json::from_value::<Self>(migrated).map_err(|e| e.to_string())
                }) {
                Ok(mut cfg) => {
                    cfg.config_version = target_version;
                    cfg.sanitize();
                    if let Err(err) = cfg.save_to_path(path) {
                        tracing::warn!(
                            ?path,
                            "migrated config.json in memory, but failed to persist: {err}"
                        );
                    } else {
                        tracing::info!(
                            ?path,
                            from_version = file_version,
                            to_version = target_version,
                            ?backup_path,
                            "migrated config.json to latest schema"
                        );
                    }
                    return ConfigLoadResult {
                        config: cfg,
                        notice: Some(ConfigLoadNotice::Migrated {
                            from_version: file_version,
                            to_version: target_version,
                            backup_path,
                        }),
                    };
                }
                Err(reason) => {
                    tracing::warn!(
                        ?path,
                        file_version,
                        ?backup_path,
                        "failed to migrate config.json ({reason}); falling back to defaults"
                    );
                    return ConfigLoadResult {
                        config: Self::default(),
                        notice: Some(ConfigLoadNotice::RecoveredCorrupt {
                            backup_path,
                            reason,
                        }),
                    };
                }
            }
        }

        match serde_json::from_value::<Self>(raw) {
            Ok(mut cfg) => {
                cfg.config_version = target_version;
                cfg.sanitize();
                ConfigLoadResult {
                    config: cfg,
                    notice: None,
                }
            }
            Err(err) => {
                let backup_path = write_config_backup(path, "corrupt", &bytes);
                tracing::warn!(
                    ?path,
                    ?backup_path,
                    "failed to deserialize config.json ({err}); backed up and falling back to defaults"
                );
                ConfigLoadResult {
                    config: Self::default(),
                    notice: Some(ConfigLoadNotice::RecoveredCorrupt {
                        backup_path,
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    /// Persist local config atomically with private (`0o600`) permissions to the OS config directory.
    pub fn save(&self) -> Result<(), VaultError> {
        let path = config_file_path();
        self.save_to_path(&path)
    }

    /// Persist local config atomically with private (`0o600`) permissions to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), VaultError> {
        let mut to_save = self.clone();
        to_save.config_version = CURRENT_CONFIG_VERSION;
        let json = serde_json::to_vec_pretty(&to_save)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(path, &json)
    }
}

/// Apply ordered, deterministic schema migrations to a raw JSON `config.json` object.
///
/// Each future breaking schema change adds a step (`v -> v + 1`) here so users jumping
/// across multiple releases upgrade cleanly in one pass.
fn migrate_config_value(
    mut raw: serde_json::Value,
    from_version: u32,
    target_version: u32,
) -> Result<serde_json::Value, String> {
    let mut version = from_version;
    while version < target_version {
        // Future breaking schema steps go here (e.g. `if version == 1 { migrate_v1_to_v2(&mut raw)?; version = 2; continue; }`).
        version = target_version;
    }
    if let Some(obj) = raw.as_object_mut() {
        obj.insert(
            "config_version".to_string(),
            serde_json::Value::from(target_version),
        );
    }
    Ok(raw)
}

/// Write a private (`0o600`) backup copy alongside `config_path` (e.g. `config.v1.bak`).
///
/// Skips writing if the backup already exists with identical bytes so repeated launches don't
/// churn backups or clobber an earlier snapshot.
fn write_config_backup(config_path: &Path, label: &str, raw_bytes: &[u8]) -> Option<PathBuf> {
    let parent = config_path.parent()?;
    let stem = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let backup = parent.join(format!("{stem}.{label}.bak"));
    if let Ok(existing) = read_bounded_regular_file(&backup, MAX_CONFIG_BYTES)
        && existing == raw_bytes
    {
        return Some(backup);
    }
    atomic_write_private(&backup, raw_bytes).ok().map(|()| backup)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fjord-cfg-test-{}-{}", name, Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp config dir");
        dir.join("config.json")
    }

    #[test]
    fn loads_legacy_config_without_schema_version_cleanly() {
        let path = temp_config_path("legacy");
        let raw = serde_json::json!({
            "vault_dir": path.parent().unwrap().join("vault"),
            "ui_theme": "midnight",
            "font_size": 14.0,
            "unknown_future_flag": true
        });
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

        let res = LocalAppConfig::load_from_path_with_report(&path);
        assert!(res.notice.is_none());
        assert_eq!(res.config.config_version, CURRENT_CONFIG_VERSION);
        assert_eq!(res.config.ui_theme, "midnight");
        assert!((res.config.font_size - 14.0).abs() < 0.01);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn backs_up_and_recovers_corrupt_config_without_data_loss() {
        let path = temp_config_path("corrupt");
        let broken = b"{ not valid json !!!";
        fs::write(&path, broken).unwrap();

        let res = LocalAppConfig::load_from_path_with_report(&path);
        let Some(ConfigLoadNotice::RecoveredCorrupt { backup_path, .. }) = res.notice else {
            panic!("expected RecoveredCorrupt notice, got {:?}", res.notice);
        };
        let bak = backup_path.expect("backup path created");
        assert_eq!(fs::read(&bak).unwrap(), broken);
        assert_eq!(res.config.config_version, CURRENT_CONFIG_VERSION);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn backs_up_newer_schema_version_and_loads_compatible_fields() {
        let path = temp_config_path("newer");
        let raw = serde_json::json!({
            "config_version": 99,
            "vault_dir": path.parent().unwrap().join("vault"),
            "ui_theme": "graphite",
            "future_only_setting": { "nested": 42 }
        });
        let bytes = serde_json::to_vec_pretty(&raw).unwrap();
        fs::write(&path, &bytes).unwrap();

        let res = LocalAppConfig::load_from_path_with_report(&path);
        let Some(ConfigLoadNotice::NewerVersion {
            file_version,
            supported_version,
            backup_path,
        }) = res.notice
        else {
            panic!("expected NewerVersion notice, got {:?}", res.notice);
        };
        assert_eq!(file_version, 99);
        assert_eq!(supported_version, CURRENT_CONFIG_VERSION);
        assert_eq!(res.config.ui_theme, "graphite");
        let bak = backup_path.expect("backup path created");
        assert!(bak.file_name().unwrap().to_string_lossy().contains("v99"));
        assert_eq!(fs::read(&bak).unwrap(), bytes);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn migrates_older_schema_version_and_preserves_backup() {
        let path = temp_config_path("migrate");
        let raw = serde_json::json!({
            "config_version": 1,
            "vault_dir": path.parent().unwrap().join("vault"),
            "ui_theme": "slate",
            "font_size": 13.5
        });
        let orig_bytes = serde_json::to_vec_pretty(&raw).unwrap();
        fs::write(&path, &orig_bytes).unwrap();

        let res = LocalAppConfig::load_from_path_for_version(&path, 2);
        let Some(ConfigLoadNotice::Migrated {
            from_version,
            to_version,
            backup_path,
        }) = res.notice
        else {
            panic!("expected Migrated notice, got {:?}", res.notice);
        };
        assert_eq!(from_version, 1);
        assert_eq!(to_version, 2);
        assert!((res.config.font_size - 13.5).abs() < 0.01);
        let bak = backup_path.expect("backup path created");
        assert_eq!(fs::read(&bak).unwrap(), orig_bytes);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn syncs_surface_themes_and_sftp_prefs_through_vault_settings() {
        // Machine A (macOS) configures light SFTP + Settings themes and custom SFTP columns.
        let mac_cfg = LocalAppConfig {
            ui_theme: "slate".to_string(),
            sftp_theme: Some("daylight".to_string()),
            settings_theme: Some("daylight".to_string()),
            sftp_date_format: "iso".to_string(),
            sftp_folders_first: true,
            sftp_col_kind: true,
            sftp_col_permissions: true,
            ..LocalAppConfig::default()
        };

        let mut synced = mac_cfg.to_vault_settings();
        synced.updated_at = 1_700_000_000_000;
        assert!(synced.sftp_prefs_synced);

        // Machine B (Windows) receives the synced settings.fjord and merges it.
        let mut win_cfg = LocalAppConfig::default();
        assert!(win_cfg.merge_vault_settings(&synced));
        assert_eq!(win_cfg.sftp_theme.as_deref(), Some("daylight"));
        assert_eq!(win_cfg.settings_theme.as_deref(), Some("daylight"));
        assert_eq!(win_cfg.sftp_date_format, "iso");
        assert!(win_cfg.sftp_folders_first);
        assert!(win_cfg.sftp_col_kind);
        assert!(win_cfg.sftp_col_permissions);
        assert_eq!(win_cfg.last_synced_settings_at, 1_700_000_000_000);

        // Re-merging the same or older timestamp is a no-op (prevents sync loops).
        assert!(!win_cfg.merge_vault_settings(&synced));

        // Legacy settings.fjord (sftp_prefs_synced == false) preserves local surface themes
        // and signals backfill so existing macOS themes upload into the vault automatically.
        let mut legacy_vs = VaultSettings::default();
        legacy_vs.updated_at = 1_600_000_000_000;
        legacy_vs.sftp_prefs_synced = false;
        let mut existing_mac = LocalAppConfig {
            sftp_theme: Some("daylight".to_string()),
            settings_theme: Some("paper".to_string()),
            ..LocalAppConfig::default()
        };
        assert!(existing_mac.needs_sftp_prefs_backfill(&legacy_vs));
        assert!(existing_mac.merge_vault_settings(&legacy_vs));
        assert_eq!(existing_mac.sftp_theme.as_deref(), Some("daylight"));
        assert_eq!(existing_mac.settings_theme.as_deref(), Some("paper"));

        // Per-OS profile syncs keybindings and font only for the matching OS.
        let mut os_prof = mac_cfg.to_os_profile();
        os_prof.font_family = Some("JetBrains Mono".to_string());
        os_prof.font_size = 13.5;
        os_prof
            .keybindings
            .insert("new_tab".to_string(), "cmd-shift-t".to_string());
        os_prof.updated_at = 1_700_000_001_000;

        let mut fresh_same_os = LocalAppConfig::default();
        assert!(fresh_same_os.merge_os_profile(&os_prof));
        assert_eq!(fresh_same_os.font_family.as_deref(), Some("JetBrains Mono"));
        assert!((fresh_same_os.font_size - 13.5).abs() < 0.01);
        assert_eq!(
            fresh_same_os.keybindings.get("new_tab").map(String::as_str),
            Some("cmd-shift-t")
        );
        // Re-merging same timestamp is a no-op.
        assert!(!fresh_same_os.merge_os_profile(&os_prof));

        // A profile from a different OS is never merged.
        os_prof.os = if current_os_id() == "macos" {
            "windows".to_string()
        } else {
            "macos".to_string()
        };
        os_prof.updated_at = 1_700_000_002_000;
        assert!(!fresh_same_os.merge_os_profile(&os_prof));
    }
}
