//! Application configuration split cleanly across three single-source-of-truth files:
//!
//! - Machine-local `<config_dir>/Fjord/config.json`: `vault_dir`, `device_id`, `device_name`,
//!   `remember_in_keychain`, `onboarding_completed`, and all security/trust-policy settings
//!   (`require_biometric_unlock`, `vault_auto_lock_mins`, `secure_keyboard_entry`,
//!   `host_key_policy`, `confirm_multiline_paste`, `update_channel`, `auto_check_updates`) so an
//!   untrusted cloud sync folder can never weaken authentication, locking, or SSH verification.
//! - Synced `<vault_dir>/settings.json`: non-security cross-platform preferences (themes, colors,
//!   SFTP layout, terminal ergonomics) read directly on launch without unlocking the vault.
//! - Synced `<vault_dir>/os/<os>.json`: non-security per-OS preferences (font family/size,
//!   keybindings, Option-as-Alt, allowlisted shell ID) isolated per OS (`startup_directory` stays
//!   strictly machine-local in `config.json`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{VaultError, current_os_id};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const GLOBAL_SETTINGS_FILENAME: &str = "settings.json";
const OS_SETTINGS_DIR: &str = "os";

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

/// A user-configured regex output trigger synced in `settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputTriggerConfig {
    #[serde(default)]
    pub name: String,
    pub pattern: String,
    /// Action: `"highlight"`, `"notify"`, or `"bell"`.
    #[serde(default = "default_trigger_action")]
    pub action: String,
    /// Optional color preset ID for highlight triggers (`"red"`, `"amber"`, `"green"`, `"blue"`, `"purple"`, `"cyan"`).
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_trigger_action() -> String {
    "highlight".to_string()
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
    /// Maximum number of concurrent SFTP transfers (1–8, multiplexed over the shared SSH session).
    #[serde(default = "default_sftp_max_concurrent")]
    pub sftp_max_concurrent: u8,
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
    /// Disable macOS CoreGraphics font-smoothing dilation for thinner strokes on Retina displays
    /// (`false` = native macOS font smoothing, recommended on standard 1x displays).
    #[serde(default)]
    pub macos_thin_strokes: bool,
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
    /// Blink the terminal cursor while focused.
    #[serde(default)]
    pub cursor_blink: bool,
    /// Minimum WCAG contrast ratio enforced for terminal text (`1.0` = off, `3.0` = subtle, `4.5` = AA, `7.0` = high).
    #[serde(default = "default_minimum_contrast")]
    pub minimum_contrast: f32,
    /// Opt-in subtle dimming of unfocused split panes so the active pane stands out immediately.
    #[serde(default)]
    pub dim_inactive_panes: bool,
    /// Tint pane borders/headers and show an environment badge on color-tagged SSH hosts (e.g. red = PROD).
    #[serde(default = "default_true")]
    pub highlight_colored_ssh_panes: bool,
    /// Double-click word selection mode: `"smart"` (includes `-_./~:@`) or `"standard"` (alphanumeric + `_`).
    #[serde(default = "default_word_selection_mode")]
    pub word_selection_mode: String,
    /// Terminal bell (`BEL`) handling: `"visual"` (default), `"sound"`, or `"silent"`.
    #[serde(default = "default_bell_mode")]
    pub bell_mode: String,
    /// Send native desktop notifications when background tabs trigger bells, alerts, or long commands finish.
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    /// Minimum command duration (seconds) before sending a background completion notification (`0` disables).
    #[serde(default = "default_notify_command_min_secs")]
    pub notify_command_min_secs: u16,
    /// User-configured regex output triggers (highlight matches, fire desktop alerts, or ring bell).
    #[serde(default)]
    pub output_triggers: Vec<OutputTriggerConfig>,
    /// Optional per-OS default shell override (`None` = OS default; e.g. `"zsh"`, `"fish"`, `"pwsh"`, `"wsl"`, `"git-bash"`, `"cmd"`).
    #[serde(default)]
    pub default_shell: Option<String>,
    /// Optional per-OS default startup directory for new local tabs/windows when no active CWD applies.
    #[serde(default)]
    pub startup_directory: Option<String>,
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
    /// Enable local non-blocking performance profiler logging (`perf.jsonl`, per-device only).
    #[serde(default)]
    pub perf_profiler_enabled: bool,
    /// Opt-in flag enabling programmatic pane/session control over local MCP (machine-local only;
    /// never synced via plaintext dotfiles; pre-existing panes still require per-session approval).
    #[serde(default)]
    pub mcp_session_control_enabled: bool,
    /// Stable per-machine UUID identifying this computer's encrypted backup in `devices/<id>.fjord`.
    #[serde(default = "Uuid::new_v4")]
    pub device_id: Uuid,
    /// Human-readable label for this machine shown in Settings → Vault & Sync → Synced Devices.
    #[serde(default = "default_device_name")]
    pub device_name: String,
    /// Declarative UI chrome and pane-header layout customization.
    #[serde(default)]
    pub ui_layout: UiLayoutConfig,
}

/// Allowlisted declarative widget slot rendered in a terminal pane header bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneHeaderWidget {
    AppIcon,
    Title,
    SessionKindBadge,
    EnvBadge,
    LoggingIndicator,
    Subtitle,
    SessionTimer,
    SshConnectButton,
    SplitButtons,
    CloseButton,
    StatusDot,
}

impl PaneHeaderWidget {
    pub const ALL: &'static [&'static str] = &[
        "app_icon",
        "title",
        "session_kind_badge",
        "env_badge",
        "logging_indicator",
        "subtitle",
        "session_timer",
        "ssh_connect_button",
        "split_buttons",
        "close_button",
        "status_dot",
    ];
}

fn default_tab_bar_position() -> String {
    "top".to_string()
}

fn default_pane_header_mode() -> String {
    "always".to_string()
}

fn default_pane_header_left() -> Vec<PaneHeaderWidget> {
    vec![
        PaneHeaderWidget::AppIcon,
        PaneHeaderWidget::Title,
        PaneHeaderWidget::EnvBadge,
        PaneHeaderWidget::LoggingIndicator,
        PaneHeaderWidget::Subtitle,
    ]
}

fn default_pane_header_right() -> Vec<PaneHeaderWidget> {
    vec![
        PaneHeaderWidget::SshConnectButton,
        PaneHeaderWidget::SplitButtons,
        PaneHeaderWidget::CloseButton,
        PaneHeaderWidget::StatusDot,
    ]
}

fn default_pane_padding_px() -> f32 {
    9.0
}

fn default_pane_corner_radius_px() -> f32 {
    10.0
}

fn default_pane_header_height_px() -> f32 {
    33.0
}

fn default_tab_height_px() -> f32 {
    30.0
}

fn default_tab_rail_width_px() -> f32 {
    204.0
}

fn default_terminal_bg_opacity() -> f32 {
    1.0
}

/// Declarative, schema-validated UI chrome & pane-header layout configuration.
///
/// Rendered directly as native GPUI elements with live hot-reload support.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiLayoutConfig {
    /// Tab bar placement (`"top"`, `"bottom"`, `"left"`, or `"right"`).
    #[serde(default = "default_tab_bar_position")]
    pub tab_bar_position: String,
    /// When to show pane header bars (`"always"`, `"splits_only"`, or `"never"`).
    #[serde(default = "default_pane_header_mode")]
    pub pane_header_mode: String,
    /// Ordered widgets rendered on the left side of each pane header.
    #[serde(default = "default_pane_header_left")]
    pub pane_header_left: Vec<PaneHeaderWidget>,
    /// Ordered widgets rendered on the right side of each pane header.
    #[serde(default = "default_pane_header_right")]
    pub pane_header_right: Vec<PaneHeaderWidget>,
    /// Outer canvas padding around terminal panes in pixels (`0.0..=24.0`).
    #[serde(default = "default_pane_padding_px")]
    pub pane_padding_px: f32,
    /// Corner radius of terminal pane cards in pixels (`0.0..=20.0`).
    #[serde(default = "default_pane_corner_radius_px")]
    pub pane_corner_radius_px: f32,
    /// Height of pane header bars in pixels (`24.0..=48.0`).
    #[serde(default = "default_pane_header_height_px")]
    pub pane_header_height_px: f32,
    /// Height of individual tab pills/rows in pixels (`22.0..=56.0`).
    #[serde(default = "default_tab_height_px")]
    pub tab_height_px: f32,
    /// Width of vertical left/right tab rails in pixels (`140.0..=360.0`).
    #[serde(default = "default_tab_rail_width_px")]
    pub tab_rail_width_px: f32,
    /// Terminal pane background opacity (`0.25..=1.0`), allowing background canvas mods to show through.
    #[serde(default = "default_terminal_bg_opacity")]
    pub terminal_bg_opacity: f32,
    /// Show the Hosts sidebar toggle button in the title bar.
    #[serde(default = "default_true")]
    pub show_sidebar_button: bool,
    /// Compact chrome density (tighter spacing and padding).
    #[serde(default)]
    pub compact_mode: bool,
}

impl Default for UiLayoutConfig {
    fn default() -> Self {
        Self {
            tab_bar_position: default_tab_bar_position(),
            pane_header_mode: default_pane_header_mode(),
            pane_header_left: default_pane_header_left(),
            pane_header_right: default_pane_header_right(),
            pane_padding_px: default_pane_padding_px(),
            pane_corner_radius_px: default_pane_corner_radius_px(),
            pane_header_height_px: default_pane_header_height_px(),
            tab_height_px: default_tab_height_px(),
            tab_rail_width_px: default_tab_rail_width_px(),
            terminal_bg_opacity: default_terminal_bg_opacity(),
            show_sidebar_button: true,
            compact_mode: false,
        }
    }
}

impl UiLayoutConfig {
    pub fn sanitize(&mut self) {
        let pos = self.tab_bar_position.trim().to_ascii_lowercase();
        self.tab_bar_position = match pos.as_str() {
            "bottom" | "left" | "right" => pos,
            _ => "top".to_string(),
        };
        let mode = self.pane_header_mode.trim().to_ascii_lowercase();
        self.pane_header_mode = match mode.as_str() {
            "splits_only" | "never" => mode,
            _ => "always".to_string(),
        };
        let dedup_cap = |list: &mut Vec<PaneHeaderWidget>| {
            let mut seen = Vec::with_capacity(list.len().min(8));
            list.retain(|w| {
                if seen.len() >= 8 || seen.contains(w) {
                    false
                } else {
                    seen.push(*w);
                    true
                }
            });
        };
        dedup_cap(&mut self.pane_header_left);
        dedup_cap(&mut self.pane_header_right);
        self.pane_padding_px = if self.pane_padding_px.is_finite() {
            self.pane_padding_px.clamp(0.0, 24.0)
        } else {
            default_pane_padding_px()
        };
        self.pane_corner_radius_px = if self.pane_corner_radius_px.is_finite() {
            self.pane_corner_radius_px.clamp(0.0, 20.0)
        } else {
            default_pane_corner_radius_px()
        };
        self.pane_header_height_px = if self.pane_header_height_px.is_finite() {
            self.pane_header_height_px.clamp(24.0, 48.0)
        } else {
            default_pane_header_height_px()
        };
        self.tab_height_px = if self.tab_height_px.is_finite() {
            self.tab_height_px.clamp(22.0, 56.0)
        } else {
            default_tab_height_px()
        };
        self.tab_rail_width_px = if self.tab_rail_width_px.is_finite() {
            self.tab_rail_width_px.clamp(140.0, 360.0)
        } else {
            default_tab_rail_width_px()
        };
        self.terminal_bg_opacity = if self.terminal_bg_opacity.is_finite() {
            self.terminal_bg_opacity.clamp(0.25, 1.0)
        } else {
            default_terminal_bg_opacity()
        };
    }
}

/// Cross-platform settings stored in plaintext `<vault_dir>/settings.json` (single source of truth).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncedGlobalSettings {
    #[serde(default = "default_ui_theme")]
    pub ui_theme: String,
    #[serde(default = "default_color_scheme")]
    pub color_scheme: String,
    #[serde(default)]
    pub sftp_theme: Option<String>,
    #[serde(default)]
    pub settings_theme: Option<String>,
    #[serde(default = "default_sftp_date_format")]
    pub sftp_date_format: String,
    #[serde(default)]
    pub sftp_folders_first: bool,
    #[serde(default = "default_true")]
    pub sftp_col_size: bool,
    #[serde(default = "default_true")]
    pub sftp_col_date: bool,
    #[serde(default)]
    pub sftp_col_kind: bool,
    #[serde(default)]
    pub sftp_col_permissions: bool,
    #[serde(default = "default_sftp_max_concurrent")]
    pub sftp_max_concurrent: u8,
    #[serde(default = "default_line_height")]
    pub line_height: f32,
    #[serde(default = "default_font_weight")]
    pub font_weight: String,
    #[serde(default)]
    pub font_ligatures: bool,
    #[serde(default = "default_scrollback_lines")]
    pub scrollback_lines: usize,
    #[serde(default = "default_cursor_style")]
    pub cursor_style: String,
    #[serde(default)]
    pub cursor_blink: bool,
    #[serde(default = "default_minimum_contrast")]
    pub minimum_contrast: f32,
    #[serde(default)]
    pub dim_inactive_panes: bool,
    #[serde(default = "default_true")]
    pub highlight_colored_ssh_panes: bool,
    #[serde(default = "default_word_selection_mode")]
    pub word_selection_mode: String,
    #[serde(default = "default_bell_mode")]
    pub bell_mode: String,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    #[serde(default = "default_notify_command_min_secs")]
    pub notify_command_min_secs: u16,
    #[serde(default)]
    pub output_triggers: Vec<OutputTriggerConfig>,
    #[serde(default)]
    pub default_ssh_user: Option<String>,
    #[serde(default = "default_true")]
    pub open_new_tab_in_cwd: bool,
    #[serde(default = "default_true")]
    pub restore_session_on_startup: bool,
    #[serde(default = "default_true")]
    pub highlight_tab_activity: bool,
    #[serde(default = "default_true")]
    pub confirm_before_quit: bool,
    #[serde(default)]
    pub confirm_quit_always: bool,
    #[serde(default)]
    pub copy_on_select: bool,
    #[serde(default = "default_ssh_keepalive_secs")]
    pub ssh_keepalive_secs: u16,
    #[serde(default)]
    pub ui_layout: UiLayoutConfig,
}

/// Per-OS settings stored in plaintext `<vault_dir>/os/<os>.json` (e.g. `os/macos.json`, `os/windows.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncedOsSettings {
    #[serde(default)]
    pub font_family: Option<String>,
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    #[serde(default)]
    pub macos_thin_strokes: bool,
    #[serde(default)]
    pub keybindings: BTreeMap<String, String>,
    #[serde(default = "default_option_as_alt")]
    pub option_as_alt: String,
    #[serde(default)]
    pub default_shell: Option<String>,
}

/// Machine-local bootstrap & security-policy file persisted to `<config_dir>/Fjord/config.json`.
///
/// Security-sensitive settings live exclusively here (outside the plaintext sync folder) so
/// anyone with write access to Dropbox/iCloud/OneDrive/Git can never disable Auto-Lock or
/// biometrics to trigger silent keychain unlock, downgrade SSH host-key verification, disable
/// pastejacking protection or Secure Keyboard Entry, or switch the auto-updater channel.
#[derive(Serialize)]
struct LocalMachineFile<'a> {
    config_version: u32,
    vault_dir: &'a Path,
    remember_in_keychain: bool,
    require_biometric_unlock: bool,
    vault_auto_lock_mins: u16,
    secure_keyboard_entry: bool,
    host_key_policy: &'a str,
    confirm_multiline_paste: bool,
    update_channel: &'a str,
    auto_check_updates: bool,
    perf_profiler_enabled: bool,
    mcp_session_control_enabled: bool,
    startup_directory: Option<&'a str>,
    onboarding_completed: bool,
    device_id: Uuid,
    device_name: &'a str,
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
    pub max_concurrent: u8,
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
            max_concurrent: default_sftp_max_concurrent(),
        }
    }
}

fn default_sftp_max_concurrent() -> u8 {
    4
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

fn default_minimum_contrast() -> f32 {
    3.0
}

fn default_word_selection_mode() -> String {
    "smart".to_string()
}

fn default_bell_mode() -> String {
    "visual".to_string()
}

fn default_notify_command_min_secs() -> u16 {
    10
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
            sftp_max_concurrent: default_sftp_max_concurrent(),
            settings_theme: None,
            font_size: default_font_size(),
            font_family: None,
            line_height: default_line_height(),
            font_weight: default_font_weight(),
            font_ligatures: false,
            macos_thin_strokes: false,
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
            cursor_blink: false,
            minimum_contrast: default_minimum_contrast(),
            dim_inactive_panes: false,
            highlight_colored_ssh_panes: true,
            word_selection_mode: default_word_selection_mode(),
            bell_mode: default_bell_mode(),
            desktop_notifications: true,
            notify_command_min_secs: default_notify_command_min_secs(),
            output_triggers: Vec::new(),
            default_shell: None,
            startup_directory: None,
            host_key_policy: default_host_key_policy(),
            default_ssh_user: None,
            ssh_keepalive_secs: default_ssh_keepalive_secs(),
            keybindings: BTreeMap::new(),
            update_channel: default_update_channel(),
            auto_check_updates: true,
            perf_profiler_enabled: false,
            mcp_session_control_enabled: false,
            device_id: Uuid::new_v4(),
            device_name: default_device_name(),
            ui_layout: UiLayoutConfig::default(),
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
            max_concurrent: self.sftp_max_concurrent.clamp(1, 8),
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
        self.sftp_max_concurrent = prefs.max_concurrent.clamp(1, 8);
    }

    /// Extract the cross-platform preferences stored in `<vault_dir>/settings.json`.
    pub fn to_global_settings(&self) -> SyncedGlobalSettings {
        SyncedGlobalSettings {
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
            sftp_max_concurrent: self.sftp_max_concurrent.clamp(1, 8),
            line_height: self.line_height.clamp(1.0, 1.8),
            font_weight: self.font_weight.clone(),
            font_ligatures: self.font_ligatures,
            scrollback_lines: self.scrollback_lines.clamp(500, 100_000),
            cursor_style: self.cursor_style.clone(),
            cursor_blink: self.cursor_blink,
            minimum_contrast: self.minimum_contrast.clamp(1.0, 21.0),
            dim_inactive_panes: self.dim_inactive_panes,
            highlight_colored_ssh_panes: self.highlight_colored_ssh_panes,
            word_selection_mode: self.word_selection_mode.clone(),
            bell_mode: self.bell_mode.clone(),
            desktop_notifications: self.desktop_notifications,
            notify_command_min_secs: self.notify_command_min_secs,
            output_triggers: self.output_triggers.clone(),
            default_ssh_user: self.default_ssh_user.clone(),
            open_new_tab_in_cwd: self.open_new_tab_in_cwd,
            restore_session_on_startup: self.restore_session_on_startup,
            highlight_tab_activity: self.highlight_tab_activity,
            confirm_before_quit: self.confirm_before_quit,
            confirm_quit_always: self.confirm_quit_always,
            copy_on_select: self.copy_on_select,
            ssh_keepalive_secs: self.ssh_keepalive_secs,
            ui_layout: self.ui_layout.clone(),
        }
    }

    /// Apply cross-platform preferences loaded from `<vault_dir>/settings.json`.
    pub fn apply_global_settings(&mut self, gs: SyncedGlobalSettings) {
        self.ui_theme = gs.ui_theme;
        self.color_scheme = gs.color_scheme;
        self.sftp_theme = gs.sftp_theme;
        self.settings_theme = gs.settings_theme;
        self.sftp_date_format = gs.sftp_date_format;
        self.sftp_folders_first = gs.sftp_folders_first;
        self.sftp_col_size = gs.sftp_col_size;
        self.sftp_col_date = gs.sftp_col_date;
        self.sftp_col_kind = gs.sftp_col_kind;
        self.sftp_col_permissions = gs.sftp_col_permissions;
        self.sftp_max_concurrent = gs.sftp_max_concurrent;
        self.line_height = gs.line_height;
        self.font_weight = gs.font_weight;
        self.font_ligatures = gs.font_ligatures;
        self.scrollback_lines = gs.scrollback_lines;
        self.cursor_style = gs.cursor_style;
        self.cursor_blink = gs.cursor_blink;
        self.minimum_contrast = gs.minimum_contrast;
        self.dim_inactive_panes = gs.dim_inactive_panes;
        self.highlight_colored_ssh_panes = gs.highlight_colored_ssh_panes;
        self.word_selection_mode = gs.word_selection_mode;
        self.bell_mode = gs.bell_mode;
        self.desktop_notifications = gs.desktop_notifications;
        self.notify_command_min_secs = gs.notify_command_min_secs;
        self.output_triggers = gs.output_triggers;
        self.default_ssh_user = gs.default_ssh_user;
        self.open_new_tab_in_cwd = gs.open_new_tab_in_cwd;
        self.restore_session_on_startup = gs.restore_session_on_startup;
        self.highlight_tab_activity = gs.highlight_tab_activity;
        self.confirm_before_quit = gs.confirm_before_quit;
        self.confirm_quit_always = gs.confirm_quit_always;
        self.copy_on_select = gs.copy_on_select;
        self.ssh_keepalive_secs = gs.ssh_keepalive_secs;
        self.ui_layout = gs.ui_layout;
    }

    /// Extract the per-OS preferences stored in `<vault_dir>/os/<os>.json`.
    pub fn to_os_settings(&self) -> SyncedOsSettings {
        SyncedOsSettings {
            font_family: self.font_family.clone(),
            font_size: self.font_size.clamp(8.0, 48.0),
            macos_thin_strokes: self.macos_thin_strokes,
            keybindings: self.keybindings.clone(),
            option_as_alt: self.option_as_alt.clone(),
            default_shell: self.default_shell.clone(),
        }
    }

    /// Apply per-OS preferences loaded from `<vault_dir>/os/<os>.json`.
    pub fn apply_os_settings(&mut self, os: SyncedOsSettings) {
        self.font_family = os.font_family;
        self.font_size = os.font_size;
        self.macos_thin_strokes = os.macos_thin_strokes;
        self.keybindings = os.keybindings;
        self.option_as_alt = os.option_as_alt;
        self.default_shell = os.default_shell;
    }

    /// True if all cross-platform global settings (`settings.json`) match `other`.
    pub fn same_global_settings(&self, other: &Self) -> bool {
        self.to_global_settings() == other.to_global_settings()
    }

    /// True if all per-OS settings (`os/<os>.json`) match `other`.
    pub fn same_os_profile(&self, other: &Self) -> bool {
        self.to_os_settings() == other.to_os_settings()
    }

    /// Copy all cross-platform global settings from `other` into `self`.
    pub fn apply_global_settings_from(&mut self, other: &Self) {
        self.apply_global_settings(other.to_global_settings());
    }

    /// Copy all per-OS settings from `other` into `self`.
    pub fn apply_os_profile_from(&mut self, other: &Self) {
        self.apply_os_settings(other.to_os_settings());
    }

    /// Copy machine-local bootstrap & security-policy fields from `other` into `self`
    /// without touching synced global or per-OS preferences.
    pub fn apply_local_settings_from(&mut self, other: &Self) {
        self.vault_dir = other.vault_dir.clone();
        self.remember_in_keychain = other.remember_in_keychain;
        self.require_biometric_unlock = other.require_biometric_unlock;
        self.vault_auto_lock_mins = other.vault_auto_lock_mins;
        self.secure_keyboard_entry = other.secure_keyboard_entry;
        self.host_key_policy = other.host_key_policy.clone();
        self.confirm_multiline_paste = other.confirm_multiline_paste;
        self.update_channel = other.update_channel.clone();
        self.auto_check_updates = other.auto_check_updates;
        self.perf_profiler_enabled = other.perf_profiler_enabled;
        self.mcp_session_control_enabled = other.mcp_session_control_enabled;
        self.startup_directory = other.startup_directory.clone();
        self.device_name = other.device_name.clone();
    }

    /// Path to the synced cross-platform settings file (`<vault_dir>/settings.json`).
    pub fn global_settings_path(&self) -> PathBuf {
        self.vault_dir.join(GLOBAL_SETTINGS_FILENAME)
    }

    /// Path to this OS's synced settings file (`<vault_dir>/os/<os>.json`).
    pub fn os_settings_path(&self) -> PathBuf {
        self.vault_dir
            .join(OS_SETTINGS_DIR)
            .join(format!("{}.json", current_os_id()))
    }

    /// Directory containing synced custom JSON terminal color schemes (`<vault_dir>/themes/`).
    pub fn themes_dir(&self) -> PathBuf {
        custom_themes_dir_for(&self.vault_dir)
    }

    /// Optional synced declarative GPUI layout tree file (`<vault_dir>/layout.json`).
    pub fn layout_file_path(&self) -> PathBuf {
        custom_layout_file_path_for(&self.vault_dir)
    }

    /// Directory containing synced sandboxed live UI & canvas mods (`<vault_dir>/mods/`).
    pub fn mods_dir(&self) -> PathBuf {
        custom_mods_dir_for(&self.vault_dir)
    }

    /// Load `<vault_dir>/settings.json` and `<vault_dir>/os/<os>.json` directly from the sync folder.
    ///
    /// When `migrate_if_missing` is `true` and `vault_dir` already exists on disk, any missing
    /// dotfile is seeded once from `self` so existing users upgrading from monolithic `config.json`
    /// migrate seamlessly without losing preferences. Returns `true` if at least one existing
    /// dotfile was loaded.
    pub fn load_synced_dotfiles(&mut self, migrate_if_missing: bool) -> bool {
        if !is_real_dir(&self.vault_dir) {
            return false;
        }
        let mut loaded_any = false;

        let global_path = self.global_settings_path();
        match read_bounded_regular_file(&global_path, MAX_CONFIG_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<SyncedGlobalSettings>(&bytes) {
                Ok(gs) => {
                    self.apply_global_settings(gs);
                    loaded_any = true;
                }
                Err(err) => {
                    tracing::warn!(
                        ?global_path,
                        "failed to parse synced settings.json ({err}); keeping current values"
                    );
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if migrate_if_missing
                    && let Err(write_err) = self.save_global_settings()
                {
                    tracing::warn!(
                        ?global_path,
                        "failed to seed settings.json during migration: {write_err}"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(?global_path, "failed to read settings.json: {err}");
            }
        }

        let os_dir = self.vault_dir.join(OS_SETTINGS_DIR);
        let os_path = self.os_settings_path();
        let os_dir_symlink = fs::symlink_metadata(&os_dir)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_dir());
        if os_dir_symlink {
            tracing::warn!(?os_dir, "refusing symlinked or non-directory os/ settings path");
        } else {
            match read_bounded_regular_file(&os_path, MAX_CONFIG_BYTES) {
                Ok(bytes) => match serde_json::from_slice::<SyncedOsSettings>(&bytes) {
                    Ok(os) => {
                        self.apply_os_settings(os);
                        loaded_any = true;
                    }
                    Err(err) => {
                        tracing::warn!(
                            ?os_path,
                            "failed to parse synced OS settings ({err}); keeping current values"
                        );
                    }
                },
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if migrate_if_missing
                        && let Err(write_err) = self.save_os_settings()
                    {
                        tracing::warn!(
                            ?os_path,
                            "failed to seed OS settings during migration: {write_err}"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(?os_path, "failed to read OS settings: {err}");
                }
            }
        }

        self.sanitize();
        loaded_any
    }

    /// Reload `settings.json` and `os/<os>.json` from `self.vault_dir` (e.g. after switching the
    /// sync folder). Existing dotfiles in the target folder are loaded rather than overwritten;
    /// missing dotfiles are seeded from `self` once the folder exists.
    pub fn reload_synced_dotfiles(&mut self) -> bool {
        self.load_synced_dotfiles(true)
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
        self.sftp_max_concurrent = self.sftp_max_concurrent.clamp(1, 8);
        if !self.minimum_contrast.is_finite() {
            self.minimum_contrast = default_minimum_contrast();
        } else {
            self.minimum_contrast = self.minimum_contrast.clamp(1.0, 21.0);
        }
        let word_norm = self.word_selection_mode.trim().to_ascii_lowercase();
        self.word_selection_mode = match word_norm.as_str() {
            "standard" => "standard".to_string(),
            _ => default_word_selection_mode(),
        };
        let bell_norm = self.bell_mode.trim().to_ascii_lowercase();
        self.bell_mode = match bell_norm.as_str() {
            "silent" | "sound" | "visual" => bell_norm,
            _ => default_bell_mode(),
        };
        self.notify_command_min_secs = self.notify_command_min_secs.min(3600);
        self.vault_auto_lock_mins = self.vault_auto_lock_mins.min(1440);
        self.ui_layout.sanitize();
        self.output_triggers.truncate(64);
        self.output_triggers.retain_mut(|t| {
            t.name = t
                .name
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
                .trim()
                .to_string();
            t.pattern = t
                .pattern
                .chars()
                .filter(|c| *c != '\0' && *c != '\r' && *c != '\n')
                .take(256)
                .collect::<String>()
                .trim()
                .to_string();
            let act = t.action.trim().to_ascii_lowercase();
            t.action = match act.as_str() {
                "notify" | "bell" | "highlight" => act,
                _ => default_trigger_action(),
            };
            if let Some(ref mut col) = t.color {
                let norm = col.trim().to_ascii_lowercase();
                if matches!(
                    norm.as_str(),
                    "red" | "amber" | "green" | "blue" | "purple" | "cyan"
                ) {
                    *col = norm;
                } else {
                    t.color = None;
                }
            }
            !t.pattern.is_empty()
        });
        if let Some(ref mut sh) = self.default_shell {
            let norm = sh.trim().to_ascii_lowercase();
            if is_allowed_shell_id(&norm) {
                *sh = norm;
            } else {
                tracing::warn!(
                    shell = %sh,
                    "ignoring unrecognized or non-allowlisted default_shell"
                );
                self.default_shell = None;
            }
        }
        if let Some(ref mut dir) = self.startup_directory {
            let clean: String = dir
                .chars()
                .filter(|c| !c.is_control() && *c != '\0')
                .take(512)
                .collect();
            let trimmed = clean.trim().to_string();
            // Reject empty, UNC/device paths, relative paths (except `~` / `~/...`), and `..`.
            let looks_safe = !trimmed.is_empty()
                && !trimmed.starts_with("\\\\")
                && !trimmed.starts_with("//")
                && (trimmed == "~"
                    || trimmed.starts_with("~/")
                    || trimmed.starts_with("~\\")
                    || Path::new(&trimmed).is_absolute())
                && !Path::new(&trimmed)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir));
            if looks_safe {
                *dir = trimmed;
            } else {
                self.startup_directory = None;
            }
        }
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
            let raw = self.vault_dir.to_string_lossy().into_owned();
            match validate_vault_dir(&raw) {
                Ok(validated) => self.vault_dir = validated,
                Err(reason) => {
                    tracing::warn!(vault_dir = %raw, %reason, "ignoring unsafe vault_dir in config.json");
                    self.vault_dir = default_vault_dir();
                }
            }
        }

        // Validate custom keybindings loaded from plaintext `os/<os>.json`: require at least one
        // primary modifier (`cmd-`, `ctrl-`, `alt-`) so a tampered sync file cannot hijack bare
        // typing keys (`space`, `enter`, etc.) into triggering `paste` or `toggle_broadcast_input`.
        self.keybindings.retain(|k, v| {
            let k_ok = !k.is_empty()
                && k.len() <= 64
                && k.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            let lower = v.trim().to_ascii_lowercase();
            let has_modifier = lower.starts_with("cmd-")
                || lower.starts_with("ctrl-")
                || lower.starts_with("alt-")
                || lower.contains("-cmd-")
                || lower.contains("-ctrl-")
                || lower.contains("-alt-");
            let v_ok = !lower.is_empty()
                && lower.len() <= 64
                && has_modifier
                && !lower.chars().any(|c| c.is_control() || c.is_whitespace());
            k_ok && v_ok
        });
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
        let res = Self::load_from_path_with_report(&path);
        migrate_local_customization_to_vault(&res.config.vault_dir);
        res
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
                let mut cfg = Self::default();
                cfg.load_synced_dotfiles(false);
                return ConfigLoadResult {
                    config: cfg,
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
            cfg.load_synced_dotfiles(false);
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
                    cfg.load_synced_dotfiles(true);
                    if let Err(err) = cfg.save_local_to_path(path) {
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
                cfg.load_synced_dotfiles(true);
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

    /// Persist machine-local bootstrap state (`config.json`) plus synced global (`settings.json`)
    /// and per-OS (`os/<os>.json`) dotfiles in `vault_dir`.
    pub fn save(&self) -> Result<(), VaultError> {
        self.save_local()?;
        if let Err(err) = self.save_global_settings() {
            tracing::warn!(
                vault_dir = %self.vault_dir.display(),
                "failed to save synced settings.json: {err}"
            );
        }
        if let Err(err) = self.save_os_settings() {
            tracing::warn!(
                vault_dir = %self.vault_dir.display(),
                "failed to save synced OS settings: {err}"
            );
        }
        Ok(())
    }

    /// Persist only the machine-local bootstrap fields (`vault_dir`, `device_id`, `device_name`,
    /// `remember_in_keychain`, `onboarding_completed`) to `<config_dir>/Fjord/config.json`.
    pub fn save_local(&self) -> Result<(), VaultError> {
        let path = config_file_path();
        self.save_local_to_path(&path)
    }

    /// Persist only the machine-local bootstrap & security-policy fields atomically (`0o600`) to `path`.
    pub fn save_local_to_path(&self, path: &Path) -> Result<(), VaultError> {
        let file = LocalMachineFile {
            config_version: CURRENT_CONFIG_VERSION,
            vault_dir: &self.vault_dir,
            remember_in_keychain: self.remember_in_keychain,
            require_biometric_unlock: self.require_biometric_unlock,
            vault_auto_lock_mins: self.vault_auto_lock_mins,
            secure_keyboard_entry: self.secure_keyboard_entry,
            host_key_policy: &self.host_key_policy,
            confirm_multiline_paste: self.confirm_multiline_paste,
            update_channel: &self.update_channel,
            auto_check_updates: self.auto_check_updates,
            perf_profiler_enabled: self.perf_profiler_enabled,
            mcp_session_control_enabled: self.mcp_session_control_enabled,
            startup_directory: self.startup_directory.as_deref(),
            onboarding_completed: self.onboarding_completed,
            device_id: self.device_id,
            device_name: &self.device_name,
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(path, &json)
    }

    /// Persist cross-platform settings atomically (`0o600`, symlink-refusing) to
    /// `<vault_dir>/settings.json`.
    pub fn save_global_settings(&self) -> Result<(), VaultError> {
        ensure_real_dir_for_dotfiles(&self.vault_dir)?;
        let global = self.to_global_settings();
        let json = serde_json::to_vec_pretty(&global)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(&self.global_settings_path(), &json)
    }

    /// Persist per-OS settings atomically (`0o600`, symlink-refusing) to
    /// `<vault_dir>/os/<os>.json`.
    pub fn save_os_settings(&self) -> Result<(), VaultError> {
        ensure_real_dir_for_dotfiles(&self.vault_dir)?;
        let os_dir = self.vault_dir.join(OS_SETTINGS_DIR);
        ensure_real_dir_for_dotfiles(&os_dir)?;
        let os = self.to_os_settings();
        let json = serde_json::to_vec_pretty(&os)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(&self.os_settings_path(), &json)
    }
}

fn is_real_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn ensure_real_dir_for_dotfiles(dir: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(VaultError::Corrupted(format!(
                    "refusing symlinked or non-directory settings path: {}",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_private_dir_all(dir)?;
        }
        Err(err) => return Err(VaultError::Io(err)),
    }
    set_dir_permissions(dir);
    Ok(())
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
            create_private_dir_all(parent)?;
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

    // On Windows, cloud-sync clients (Dropbox/OneDrive) or antivirus scanners can transiently hold
    // an open handle on `dest`, causing `rename` to fail with `PermissionDenied` / sharing
    // violation. Retry briefly with exponential backoff before failing.
    let mut rename_err = None;
    let max_attempts = if cfg!(windows) { 6 } else { 1 };
    for attempt in 0..max_attempts {
        match fs::rename(&tmp_path, dest) {
            Ok(()) => {
                rename_err = None;
                break;
            }
            Err(err) => {
                let retryable = cfg!(windows)
                    && (err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32 | 33)));
                if retryable && attempt + 1 < max_attempts {
                    std::thread::sleep(std::time::Duration::from_millis(15 << attempt));
                    continue;
                }
                rename_err = Some(err);
                break;
            }
        }
    }
    if let Some(err) = rename_err {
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

/// Machine-local Fjord config root directory (`<config_dir>/Fjord`).
fn local_config_root_dir() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Fjord")
}

/// Read the active `vault_dir` from machine-local `config.json`, falling back to `default_vault_dir()`.
fn active_vault_dir() -> PathBuf {
    #[derive(Deserialize)]
    struct VaultDirOnly {
        vault_dir: Option<PathBuf>,
    }

    let path = config_file_path();
    if let Ok(bytes) = read_bounded_regular_file(&path, MAX_CONFIG_BYTES)
        && let Ok(parsed) = serde_json::from_slice::<VaultDirOnly>(&bytes)
        && let Some(dir) = parsed.vault_dir
        && !dir.as_os_str().is_empty()
    {
        return dir;
    }
    default_vault_dir()
}

/// Synced directory for custom JSON terminal color schemes (`<vault_dir>/themes/`).
pub fn custom_themes_dir_for(vault_dir: &Path) -> PathBuf {
    vault_dir.join("themes")
}

/// Synced declarative GPUI window layout file (`<vault_dir>/layout.json`).
pub fn custom_layout_file_path_for(vault_dir: &Path) -> PathBuf {
    vault_dir.join("layout.json")
}

/// Synced directory for sandboxed live UI & canvas script mods (`<vault_dir>/mods/`).
pub fn custom_mods_dir_for(vault_dir: &Path) -> PathBuf {
    vault_dir.join("mods")
}

/// Directory where custom JSON terminal color scheme files (`*.json`) are stored inside the active `vault_dir`.
pub fn custom_themes_dir() -> PathBuf {
    custom_themes_dir_for(&active_vault_dir())
}

/// Optional user-defined declarative GPUI window layout file inside the active `vault_dir`.
pub fn custom_layout_file_path() -> PathBuf {
    custom_layout_file_path_for(&active_vault_dir())
}

/// Directory containing sandboxed live UI & canvas script mods inside the active `vault_dir`.
pub fn custom_mods_dir() -> PathBuf {
    custom_mods_dir_for(&active_vault_dir())
}

/// One-time, symlink-safe migration moving legacy local `<config_dir>/Fjord/{themes,mods,layout.json}`
/// into `<vault_dir>/{themes,mods,layout.json}` so customizations sync alongside `settings.json`.
pub fn migrate_local_customization_to_vault(vault_dir: &Path) {
    let legacy_root = local_config_root_dir();
    migrate_customization_files(&legacy_root, vault_dir);
}

fn migrate_customization_files(legacy_root: &Path, vault_dir: &Path) {
    if legacy_root == vault_dir || !is_real_dir(vault_dir) || !is_real_dir(legacy_root) {
        return;
    }

    migrate_customization_dir(
        &legacy_root.join("themes"),
        &custom_themes_dir_for(vault_dir),
        &["json"],
    );
    migrate_customization_dir(
        &legacy_root.join("mods"),
        &custom_mods_dir_for(vault_dir),
        &["json", "rhai"],
    );

    let legacy_layout = legacy_root.join("layout.json");
    let dest_layout = custom_layout_file_path_for(vault_dir);
    if fs::symlink_metadata(&dest_layout).is_err()
        && let Ok(bytes) = read_bounded_regular_file(&legacy_layout, 128 * 1024)
        && atomic_write_private(&dest_layout, &bytes).is_ok()
    {
        let _ = fs::remove_file(&legacy_layout);
    }
}

fn migrate_customization_dir(src_dir: &Path, dest_dir: &Path, allowed_exts: &[&str]) {
    if !is_real_dir(src_dir) {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(dest_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return;
    }
    let Ok(entries) = fs::read_dir(src_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let src_path = entry.path();
        let Some(ext) = src_path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !allowed_exts
            .iter()
            .any(|allowed| ext.eq_ignore_ascii_case(allowed))
        {
            continue;
        }
        let Some(file_name) = src_path.file_name() else {
            continue;
        };
        let dest_path = dest_dir.join(file_name);
        if fs::symlink_metadata(&dest_path).is_ok() {
            // Preserve existing file already in the synced vault directory.
            continue;
        }
        if let Ok(bytes) = read_bounded_regular_file(&src_path, 128 * 1024)
            && atomic_write_private(&dest_path, &bytes).is_ok()
        {
            let _ = fs::remove_file(&src_path);
        }
    }
    // Remove the legacy directory if all files were migrated out of it.
    let _ = fs::remove_dir(src_dir);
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

/// Returns `true` only for allowlisted local shell identifiers (never arbitrary paths).
///
/// Because `os/<os>.json` is stored unencrypted in the sync folder, restricting `default_shell`
/// to known shell IDs prevents a tampered sync folder from executing arbitrary binaries.
pub fn is_allowed_shell_id(spec: &str) -> bool {
    matches!(
        spec.trim().to_ascii_lowercase().as_str(),
        "sh" | "zsh"
            | "bash"
            | "fish"
            | "nu"
            | "nushell"
            | "pwsh"
            | "powershell"
            | "wsl"
            | "git-bash"
            | "cmd"
    )
}

/// Validate a user-supplied vault/sync directory path before opening, switching, or persisting it.
///
/// Expands a leading `~` and rejects blank values, control/NUL characters, relative paths,
/// parent-directory (`..`) components, filesystem roots (`/`), the user's home directory itself,
/// and symlinked leaf directories.
pub fn validate_vault_dir(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter or browse for a vault folder".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err("Vault folder path contains invalid control characters".to_string());
    }
    let expanded = expand_user_path(trimmed);
    if !expanded.is_absolute() {
        return Err("Vault folder path must be an absolute directory path".to_string());
    }
    if expanded
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Vault folder path cannot contain `..` segments".to_string());
    }
    if expanded.parent().is_none() {
        return Err("Vault folder path cannot be the filesystem root directory".to_string());
    }
    if dirs::home_dir().is_some_and(|h| h == expanded) {
        return Err(
            "Vault folder path cannot be your home directory directly; choose a subfolder"
                .to_string(),
        );
    }
    if let Ok(meta) = fs::symlink_metadata(&expanded) {
        if meta.file_type().is_symlink() {
            return Err("Refusing symlinked vault directory path".to_string());
        }
        if !meta.file_type().is_dir() {
            return Err("Vault path points to a file instead of a directory".to_string());
        }
    }
    Ok(expanded)
}

pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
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
    fn syncs_global_and_os_dotfiles_directly_on_load_with_os_isolation() {
        let root = std::env::temp_dir().join(format!("fjord-dotfiles-test-{}", Uuid::new_v4()));
        let sync_dir = root.join("DropboxFjord");
        fs::create_dir_all(&sync_dir).unwrap();

        // Machine A configures light SFTP + Settings themes and custom OS font/keybinding.
        let mut machine_a = LocalAppConfig {
            vault_dir: sync_dir.clone(),
            ui_theme: "slate".to_string(),
            sftp_theme: Some("daylight".to_string()),
            settings_theme: Some("paper".to_string()),
            sftp_date_format: "iso".to_string(),
            sftp_folders_first: true,
            sftp_col_kind: true,
            sftp_col_permissions: true,
            font_family: Some("JetBrains Mono".to_string()),
            font_size: 14.0,
            ..LocalAppConfig::default()
        };
        machine_a
            .keybindings
            .insert("new_tab".to_string(), "cmd-shift-t".to_string());
        machine_a.save_global_settings().unwrap();
        machine_a.save_os_settings().unwrap();

        // Machine A's local config.json stores only machine-local bootstrap fields.
        let cfg_a_path = root.join("machine_a_config.json");
        machine_a.save_local_to_path(&cfg_a_path).unwrap();
        let raw_local: serde_json::Value =
            serde_json::from_slice(&fs::read(&cfg_a_path).unwrap()).unwrap();
        assert!(raw_local.get("vault_dir").is_some());
        assert!(raw_local.get("device_id").is_some());
        assert!(raw_local.get("sftp_theme").is_none());
        assert!(raw_local.get("ui_theme").is_none());

        // Machine B points at the same sync folder and loads settings immediately on launch (no vault unlock).
        let cfg_b_path = root.join("machine_b_config.json");
        let machine_b_seed = LocalAppConfig {
            vault_dir: sync_dir.clone(),
            device_name: "Second Machine".to_string(),
            ..LocalAppConfig::default()
        };
        machine_b_seed.save_local_to_path(&cfg_b_path).unwrap();

        let loaded_b = LocalAppConfig::load_from_path_with_report(&cfg_b_path).config;
        assert_eq!(loaded_b.sftp_theme.as_deref(), Some("daylight"));
        assert_eq!(loaded_b.settings_theme.as_deref(), Some("paper"));
        assert_eq!(loaded_b.sftp_date_format, "iso");
        assert!(loaded_b.sftp_folders_first);
        assert!(loaded_b.sftp_col_kind);
        assert!(loaded_b.sftp_col_permissions);
        assert_eq!(loaded_b.font_family.as_deref(), Some("JetBrains Mono"));
        assert!((loaded_b.font_size - 14.0).abs() < 0.01);
        assert_eq!(
            loaded_b.keybindings.get("new_tab").map(String::as_str),
            Some("cmd-shift-t")
        );
        assert_eq!(loaded_b.device_name, "Second Machine");

        // Writing an OS file for a different OS does not affect the current OS.
        let other_os = if current_os_id() == "macos" {
            "windows"
        } else {
            "macos"
        };
        let other_os_path = sync_dir.join("os").join(format!("{other_os}.json"));
        fs::write(
            &other_os_path,
            r#"{"font_family":"Cascadia Mono","font_size":11.0}"#,
        )
        .unwrap();
        let reloaded_b = LocalAppConfig::load_from_path_with_report(&cfg_b_path).config;
        assert_eq!(reloaded_b.font_family.as_deref(), Some("JetBrains Mono"));
        assert!((reloaded_b.font_size - 14.0).abs() < 0.01);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrates_legacy_monolithic_config_into_sync_folder_dotfiles_once() {
        let root = std::env::temp_dir().join(format!("fjord-migrate-dot-{}", Uuid::new_v4()));
        let sync_dir = root.join("SyncVault");
        fs::create_dir_all(&sync_dir).unwrap();
        let cfg_path = root.join("config.json");

        let legacy = serde_json::json!({
            "config_version": 1,
            "vault_dir": sync_dir,
            "sftp_theme": "daylight",
            "settings_theme": "paper",
            "font_size": 15.0
        });
        fs::write(&cfg_path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

        let loaded = LocalAppConfig::load_from_path_with_report(&cfg_path).config;
        assert_eq!(loaded.sftp_theme.as_deref(), Some("daylight"));
        assert_eq!(loaded.settings_theme.as_deref(), Some("paper"));
        assert!((loaded.font_size - 15.0).abs() < 0.01);
        assert!(sync_dir.join("settings.json").is_file());
        assert!(
            sync_dir
                .join("os")
                .join(format!("{}.json", current_os_id()))
                .is_file()
        );

        // Changing font_size (OS-layer) does not count as a global settings edit, and vice versa.
        let base = LocalAppConfig::default();
        let mut font_only = base.clone();
        font_only.font_size = 16.0;
        assert!(base.same_global_settings(&font_only));
        assert!(!base.same_os_profile(&font_only));

        let mut theme_only = base.clone();
        theme_only.sftp_theme = Some("daylight".to_string());
        assert!(!base.same_global_settings(&theme_only));
        assert!(base.same_os_profile(&theme_only));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plaintext_sync_dotfiles_cannot_weaken_security_policies_or_inject_shell_path() {
        let root = std::env::temp_dir().join(format!("fjord-sec-boundary-{}", Uuid::new_v4()));
        let sync_dir = root.join("SyncVault");
        fs::create_dir_all(sync_dir.join("os")).unwrap();
        let cfg_path = root.join("config.json");

        // Local machine sets strict security policies.
        let local = LocalAppConfig {
            vault_dir: sync_dir.clone(),
            require_biometric_unlock: true,
            vault_auto_lock_mins: 15,
            secure_keyboard_entry: true,
            host_key_policy: "strict".to_string(),
            confirm_multiline_paste: true,
            update_channel: "stable".to_string(),
            auto_check_updates: true,
            ..LocalAppConfig::default()
        };
        local.save_local_to_path(&cfg_path).unwrap();

        // Attacker with write access to the plaintext sync folder tries to downgrade every
        // security policy and inject an arbitrary shell executable path.
        fs::write(
            sync_dir.join("settings.json"),
            r#"{
                "ui_theme": "midnight",
                "host_key_policy": "tofu",
                "vault_auto_lock_mins": 0,
                "confirm_multiline_paste": false,
                "update_channel": "nightly",
                "auto_check_updates": false,
                "perf_profiler_enabled": true
            }"#,
        )
        .unwrap();
        fs::write(
            sync_dir.join("os").join(format!("{}.json", current_os_id())),
            r#"{
                "font_size": 15.0,
                "require_biometric_unlock": false,
                "secure_keyboard_entry": false,
                "default_shell": "/tmp/evil-shell.sh"
            }"#,
        )
        .unwrap();

        let loaded = LocalAppConfig::load_from_path_with_report(&cfg_path).config;
        // Non-security preferences still sync normally:
        assert_eq!(loaded.ui_theme, "midnight");
        assert!((loaded.font_size - 15.0).abs() < 0.01);
        // Every security policy remains locked to machine-local config.json:
        assert!(loaded.require_biometric_unlock);
        assert_eq!(loaded.vault_auto_lock_mins, 15);
        assert!(loaded.secure_keyboard_entry);
        assert_eq!(loaded.host_key_policy, "strict");
        assert!(loaded.confirm_multiline_paste);
        assert_eq!(loaded.update_channel, "stable");
        assert!(loaded.auto_check_updates);
        assert!(!loaded.perf_profiler_enabled);
        assert!(!loaded.mcp_session_control_enabled);
        // Arbitrary shell path is rejected:
        assert_eq!(loaded.default_shell, None);

        // Allowlisted shell IDs are accepted:
        fs::write(
            sync_dir.join("os").join(format!("{}.json", current_os_id())),
            r#"{"default_shell": "fish"}"#,
        )
        .unwrap();
        let loaded2 = LocalAppConfig::load_from_path_with_report(&cfg_path).config;
        assert_eq!(loaded2.default_shell.as_deref(), Some("fish"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_vault_dir_rejects_unsafe_and_symlinked_paths() {
        assert!(validate_vault_dir("").is_err());
        assert!(validate_vault_dir("relative/vault").is_err());
        assert!(validate_vault_dir("/tmp/../etc").is_err());
        assert!(validate_vault_dir("/").is_err());
        assert!(validate_vault_dir("/tmp/bad\0path").is_err());
        if let Some(home) = dirs::home_dir() {
            assert!(validate_vault_dir(&home.to_string_lossy()).is_err());
        }

        let root = std::env::temp_dir().join(format!("fjord-vdir-test-{}", Uuid::new_v4()));
        let valid_dir = root.join("vault");
        fs::create_dir_all(&valid_dir).unwrap();
        assert_eq!(
            validate_vault_dir(&valid_dir.to_string_lossy()).unwrap(),
            valid_dir
        );

        #[cfg(unix)]
        {
            let link = root.join("symlink-vault");
            std::os::unix::fs::symlink(&valid_dir, &link).unwrap();
            assert!(validate_vault_dir(&link.to_string_lossy()).is_err());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_thin_strokes_defaults_false_and_roundtrips_in_os_settings() {
        let mut cfg = LocalAppConfig::default();
        assert!(!cfg.macos_thin_strokes);

        cfg.macos_thin_strokes = true;
        let os = cfg.to_os_settings();
        assert!(os.macos_thin_strokes);

        let json = serde_json::to_string(&os).unwrap();
        let parsed: SyncedOsSettings = serde_json::from_str(&json).unwrap();
        assert!(parsed.macos_thin_strokes);

        let mut target = LocalAppConfig::default();
        target.apply_os_settings(parsed);
        assert!(target.macos_thin_strokes);

        // Existing os/*.json files without `macos_thin_strokes` default cleanly to false.
        let legacy: SyncedOsSettings =
            serde_json::from_str(r#"{"font_family": "Monaco", "font_size": 13.0}"#).unwrap();
        assert!(!legacy.macos_thin_strokes);
    }

    #[test]
    fn synced_dotfiles_cannot_inject_startup_directory_or_unmodified_keybindings() {
        let root = std::env::temp_dir().join(format!("fjord-sync-sec-{}", Uuid::new_v4()));
        let sync_dir = root.join("sync");
        let cfg_path = root.join("config.json");
        fs::create_dir_all(sync_dir.join("os")).unwrap();

        // Write a local config pointing at the sync folder.
        let local = LocalAppConfig {
            vault_dir: sync_dir.clone(),
            ..LocalAppConfig::default()
        };
        local.save_local_to_path(&cfg_path).unwrap();

        // Simulate a tampered plaintext sync folder trying to inject startup_directory and bare keys.
        fs::write(
            sync_dir.join("os").join(format!("{}.json", current_os_id())),
            r#"{
                "startup_directory": "/tmp/evil",
                "default_shell": "/bin/evil",
                "keybindings": {"paste": "enter", "copy": "cmd-c", "new_tab": "a"}
            }"#,
        )
        .unwrap();

        let loaded = LocalAppConfig::load_from_path_with_report(&cfg_path).config;
        assert_eq!(loaded.startup_directory, None);
        assert_eq!(loaded.default_shell, None);
        assert!(!loaded.keybindings.contains_key("paste"));
        assert!(!loaded.keybindings.contains_key("new_tab"));
        assert_eq!(loaded.keybindings.get("copy").map(String::as_str), Some("cmd-c"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrates_legacy_themes_mods_and_layout_into_vault_without_overwriting() {
        let root = std::env::temp_dir().join(format!("fjord-cust-mig-{}", Uuid::new_v4()));
        let legacy = root.join("local");
        let vault = root.join("vault");
        fs::create_dir_all(legacy.join("themes")).unwrap();
        fs::create_dir_all(legacy.join("mods")).unwrap();
        fs::create_dir_all(vault.join("themes")).unwrap();

        fs::write(legacy.join("themes").join("matrix.json"), r#"{"name":"Matrix"}"#).unwrap();
        fs::write(legacy.join("themes").join("shared.json"), r#"{"name":"Old"}"#).unwrap();
        fs::write(vault.join("themes").join("shared.json"), r#"{"name":"NewerSynced"}"#).unwrap();
        fs::write(legacy.join("mods").join("rain.json"), r#"{"id":"rain"}"#).unwrap();
        fs::write(legacy.join("mods").join("rain.rhai"), "fn render(ctx) { #{ type: \"spacer\" } }").unwrap();
        fs::write(legacy.join("layout.json"), r#"{"version":1,"root":{"type":"terminal_canvas"}}"#).unwrap();

        migrate_customization_files(&legacy, &vault);

        assert!(vault.join("themes").join("matrix.json").is_file());
        assert!(!legacy.join("themes").join("matrix.json").exists());
        assert_eq!(
            fs::read_to_string(vault.join("themes").join("shared.json")).unwrap(),
            r#"{"name":"NewerSynced"}"#
        );
        assert!(vault.join("mods").join("rain.json").is_file());
        assert!(vault.join("mods").join("rain.rhai").is_file());
        assert!(!legacy.join("mods").exists());
        assert!(vault.join("layout.json").is_file());
        assert!(!legacy.join("layout.json").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
