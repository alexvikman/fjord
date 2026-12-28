//! Settings view with Appearance, Terminal, Keybindings, Vault & Sync, SSH, SFTP, and Updates sections.
//! Edits stay in a draft until the user clicks Save.

mod appearance;
mod keybindings;
mod mcp;
mod sftp;
mod ssh;
mod terminal;
mod updates;
mod vault;
use std::path::PathBuf;

use fjord_ssh::agent::{AgentStatus, detect_agent_status};
use fjord_ssh::known_hosts::{KnownHostSummary, list_known_hosts, remove_known_host_line};
use fjord_vault::{
    LocalAppConfig, OutputTriggerConfig, VaultStore, current_os_id, custom_themes_dir,
    expand_user_path, validate_vault_dir,
};
use gpui::{
    AnyElement, App, Context, Entity, EventEmitter, FocusHandle, Focusable, FontWeight,
    KeyDownEvent, MouseButton, PathPromptOptions, ScrollHandle, SharedString, Subscription, Task,
    Window, div, prelude::*, px, rgb,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::actions::{KEYBINDING_SPECS, display_keystroke, format_recorded_keystroke};
use crate::native_menu;
use crate::session_state::summarize_saved_app_state_json;
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::terminal_view::parse_font_weight;
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{
    ColorScheme, HOST_COLOR_PRESETS, Theme, UI_THEMES, host_color_hex, load_all_color_schemes,
    resolve_startup_mono_font_family,
};
use crate::updater::{
    UpdateChannel, UpdateState, can_self_install_for_channel, can_self_install_release,
    current_version_label, open_release_url,
};

/// Events emitted by `SettingsModal` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum SettingsEvent {
    /// Live preview whenever the user changes a Window, SFTP, or Terminal theme.
    PreviewTheme {
        ui_theme_id: String,
        color_scheme_id: String,
        sftp_theme_id: Option<String>,
    },
    /// User clicked Save: persist and apply the updated configuration.
    Save {
        config: Box<LocalAppConfig>,
        sync_folder_changed: bool,
        global_settings_edited: bool,
        os_profile_edited: bool,
    },
    /// User unlocked or initialized a vault directly from Vault & Sync settings.
    VaultDirUpdated(Box<LocalAppConfig>),
    SchemesReloaded(Vec<ColorScheme>),
    ImportSshConfig,
    OpenSshKeys,
    CheckUpdates(UpdateChannel),
    InstallUpdate(UpdateChannel),
    CopyDebugInfo,
    ExportPerfReport,
    RestoreDeviceSession(Uuid),
    DeleteDeviceBackup(Uuid),
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    Appearance,
    Terminal,
    Keybindings,
    Vault,
    Ssh,
    Sftp,
    Mcp,
    Updates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppearanceTarget {
    MainWindow,
    Sftp,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    CustomFont,
    StartupDirectory,
    TriggerName,
    TriggerPattern,
    SyncFolder,
    VaultPassphrase,
    DeviceName,
    DefaultSshUser,
    DefaultSshProxy,
    KnownHostsFilter,
}

/// Interactive two-pane Settings view with explicit Save/Cancel and scrollable body.
pub struct SettingsModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    scroll_handle: ScrollHandle,
    needs_initial_focus: bool,

    section: SettingsSection,
    appearance_target: AppearanceTarget,
    active_field: ActiveField,
    initial_vault_dir: PathBuf,
    initial_config: LocalAppConfig,
    draft: LocalAppConfig,
    dirty: bool,
    schemes: Vec<ColorScheme>,
    mono_fonts: Vec<String>,
    all_fonts: Vec<String>,
    available_shells: Vec<(String, String)>,
    agent_status: AgentStatus,
    sidebar: Entity<VaultSidebar>,
    _sidebar_sub: Subscription,
    vault_unlocked: bool,
    windows_context_menu_enabled: bool,

    custom_font_buf: TextFieldState,
    startup_dir_buf: TextFieldState,
    trigger_name_buf: TextFieldState,
    trigger_pattern_buf: TextFieldState,
    trigger_action_draft: String,
    trigger_color_draft: String,
    trigger_error: Option<String>,
    sync_path_buf: TextFieldState,
    vault_passphrase_buf: TextFieldState,
    vault_error: Option<String>,
    device_name_buf: TextFieldState,
    default_user_buf: TextFieldState,
    default_ssh_proxy_buf: TextFieldState,
    ssh_proxy_error: Option<String>,
    known_hosts_entries: Vec<KnownHostSummary>,
    known_hosts_filter_buf: TextFieldState,
    known_hosts_error: Option<String>,
    recording_keybinding: Option<&'static str>,
    status_note: Option<String>,
    update_state: UpdateState,
    _browse_task: Option<Task<()>>,
}

impl EventEmitter<SettingsEvent> for SettingsModal {}

impl Focusable for SettingsModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for SettingsModal {
    fn drop(&mut self) {
        self.vault_passphrase_buf.zeroize();
    }
}

impl SettingsModal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: LocalAppConfig,
        schemes: Vec<ColorScheme>,
        mono_fonts: Vec<String>,
        all_fonts: Vec<String>,
        sidebar: Entity<VaultSidebar>,
        ui_font_family: SharedString,
        initial_section: SettingsSection,
        update_state: UpdateState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let theme = Theme::resolve_surface(
            config.settings_theme.as_deref(),
            &config.ui_theme,
            &config.color_scheme,
            &schemes,
        );
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let initial_vault_dir = config.vault_dir.clone();
        let vault_unlocked = sidebar.read(cx).is_unlocked();
        let sidebar_sub = cx.subscribe(&sidebar, |this, sb, ev: &SidebarEvent, cx| {
            if matches!(
                ev,
                SidebarEvent::VaultChanged | SidebarEvent::VaultUnlocked | SidebarEvent::VaultLocked
            ) {
                this.vault_unlocked = sb.read(cx).is_unlocked();
                if matches!(ev, SidebarEvent::VaultLocked) {
                    this.vault_passphrase_buf.zeroize();
                }
                if this.vault_unlocked {
                    this.vault_error = None;
                }
                cx.notify();
            }
        });
        let custom_font_buf =
            TextFieldState::with_text(config.font_family.clone().unwrap_or_default());
        let startup_dir_buf =
            TextFieldState::with_text(config.startup_directory.clone().unwrap_or_default());
        let sync_path_buf =
            TextFieldState::with_text(config.vault_dir.to_string_lossy().into_owned());
        let device_name_buf = TextFieldState::with_text(config.device_name.clone());
        let default_user_buf =
            TextFieldState::with_text(config.default_ssh_user.clone().unwrap_or_default());
        let default_ssh_proxy_buf =
            TextFieldState::with_text(config.default_ssh_proxy.clone().unwrap_or_default());
        let available_shells = fjord_ssh::pty::detect_available_shells();
        let agent_status = detect_agent_status();
        let (known_hosts_entries, known_hosts_error) = match list_known_hosts() {
            Ok(list) => (list, None),
            Err(err) => (Vec::new(), Some(err)),
        };

        Self {
            theme,
            ui_font_family,
            focus_handle,
            scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
            section: initial_section,
            appearance_target: AppearanceTarget::MainWindow,
            active_field: ActiveField::None,
            initial_vault_dir,
            initial_config: config.clone(),
            draft: config,
            dirty: false,
            schemes,
            mono_fonts,
            all_fonts,
            available_shells,
            agent_status,
            sidebar,
            _sidebar_sub: sidebar_sub,
            vault_unlocked,
            windows_context_menu_enabled: crate::windows_shell::explorer_context_menu_enabled(),
            custom_font_buf,
            startup_dir_buf,
            trigger_name_buf: TextFieldState::new(),
            trigger_pattern_buf: TextFieldState::new(),
            trigger_action_draft: "highlight".to_string(),
            trigger_color_draft: "red".to_string(),
            trigger_error: None,
            sync_path_buf,
            vault_passphrase_buf: TextFieldState::new(),
            vault_error: None,
            device_name_buf,
            default_user_buf,
            default_ssh_proxy_buf,
            ssh_proxy_error: None,
            known_hosts_entries,
            known_hosts_filter_buf: TextFieldState::new(),
            known_hosts_error,
            recording_keybinding: None,
            status_note: None,
            update_state,
            _browse_task: None,
        }
    }

    pub fn set_update_state(&mut self, state: UpdateState, cx: &mut Context<Self>) {
        self.update_state = state;
        cx.notify();
    }

    pub fn set_section(&mut self, section: SettingsSection, cx: &mut Context<Self>) {
        self.section = section;
        self.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
        cx.notify();
    }

    pub fn is_entering_secret(&self) -> bool {
        self.active_field == ActiveField::VaultPassphrase
    }

    fn mark_dirty(&mut self, cx: &mut Context<Self>) {
        self.dirty = true;
        self.status_note = None;
        cx.notify();
    }

    fn preview_theme(&mut self, cx: &mut Context<Self>) {
        self.theme = Theme::resolve_surface(
            self.draft.settings_theme.as_deref(),
            &self.draft.ui_theme,
            &self.draft.color_scheme,
            &self.schemes,
        );
        self.dirty = true;
        self.status_note = None;
        cx.emit(SettingsEvent::PreviewTheme {
            ui_theme_id: self.draft.ui_theme.clone(),
            color_scheme_id: self.draft.color_scheme.clone(),
            sftp_theme_id: self.draft.sftp_theme.clone(),
        });
        cx.notify();
    }

    fn submit_vault_unlock(&mut self, cx: &mut Context<Self>) -> bool {
        let expanded = match validate_vault_dir(&self.sync_path_buf.text()) {
            Ok(path) => path,
            Err(err) => {
                self.vault_error = Some(err);
                self.active_field = ActiveField::SyncFolder;
                cx.notify();
                return false;
            }
        };
        let pass = Zeroizing::new(self.vault_passphrase_buf.take_text());
        if pass.is_empty() {
            self.vault_error = Some("Enter your master passphrase".to_string());
            self.active_field = ActiveField::VaultPassphrase;
            cx.notify();
            return false;
        }

        let remember = self.draft.remember_in_keychain;
        let require_bio = self.draft.require_biometric_unlock;
        let result = self.sidebar.update(cx, |sb, cx| {
            sb.switch_and_unlock_vault(expanded.clone(), &pass, remember, require_bio, cx)
        });
        drop(pass);

        match result {
            Ok(existed) => {
                self.draft.vault_dir = expanded.clone();
                self.initial_vault_dir = expanded;
                self.vault_unlocked = true;
                self.vault_error = None;
                self.active_field = ActiveField::None;
                self.status_note = Some(if existed {
                    "Unlocked existing encrypted vault".to_string()
                } else {
                    "Created new encrypted vault".to_string()
                });
                cx.emit(SettingsEvent::VaultDirUpdated(Box::new(self.draft.clone())));
                cx.notify();
                true
            }
            Err(err) => {
                self.vault_error = Some(err);
                self.active_field = ActiveField::VaultPassphrase;
                cx.notify();
                false
            }
        }
    }

    fn save_all(&mut self, cx: &mut Context<Self>) {
        // If the user entered a passphrase for the selected sync folder, unlock/create first
        // so wrong passphrases surface inline before closing Settings.
        if !self.vault_passphrase_buf.is_empty() && !self.submit_vault_unlock(cx) {
            return;
        }

        let trimmed_font = self.custom_font_buf.text().trim().to_string();
        self.draft.font_family = if trimmed_font.is_empty() {
            None
        } else {
            Some(trimmed_font)
        };

        let trimmed_dir = self.startup_dir_buf.text().trim().to_string();
        self.draft.startup_directory = if trimmed_dir.is_empty() {
            None
        } else {
            Some(trimmed_dir)
        };

        let sync_raw = self.sync_path_buf.text();
        if !sync_raw.trim().is_empty() {
            match validate_vault_dir(&sync_raw) {
                Ok(validated) => self.draft.vault_dir = validated,
                Err(err) => {
                    self.section = SettingsSection::Vault;
                    self.vault_error = Some(err);
                    self.active_field = ActiveField::SyncFolder;
                    cx.notify();
                    return;
                }
            }
        }

        let trimmed_user = self.default_user_buf.text().trim().to_string();
        self.draft.default_ssh_user = if trimmed_user.is_empty() {
            None
        } else {
            Some(trimmed_user)
        };

        let trimmed_proxy = self.default_ssh_proxy_buf.text().trim().to_string();
        if trimmed_proxy.is_empty() {
            self.draft.default_ssh_proxy = None;
            self.ssh_proxy_error = None;
        } else {
            match fjord_ssh::SshProxyConfig::parse(&trimmed_proxy) {
                Ok(_) => {
                    self.draft.default_ssh_proxy = Some(trimmed_proxy);
                    self.ssh_proxy_error = None;
                }
                Err(err) => {
                    self.section = SettingsSection::Ssh;
                    self.ssh_proxy_error = Some(err);
                    self.active_field = ActiveField::DefaultSshProxy;
                    cx.notify();
                    return;
                }
            }
        }

        let clean_dev: String = self
            .device_name_buf
            .text()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        if !clean_dev.trim().is_empty() {
            self.draft.device_name = clean_dev.trim().to_string();
        }

        let sync_folder_changed = self.draft.vault_dir != self.initial_vault_dir;
        let global_settings_edited = !self.draft.same_global_settings(&self.initial_config);
        let os_profile_edited = !self.draft.same_os_profile(&self.initial_config);
        self.dirty = false;

        cx.emit(SettingsEvent::Save {
            config: Box::new(self.draft.clone()),
            sync_folder_changed,
            global_settings_edited,
            os_profile_edited,
        });
    }

    fn browse_sync_folder(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select Vault Sync Folder".into()),
        });

        let task = cx.spawn(async move |weak, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await
                && let Some(chosen) = paths.into_iter().next()
            {
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.sync_path_buf
                                .set_text(chosen.to_string_lossy().into_owned());
                            this.vault_passphrase_buf.zeroize();
                            this.vault_error = None;
                            // Immediately focus the passphrase prompt when pointing at a folder
                            // containing an existing vault (or switching to a new vault directory).
                            if chosen != this.initial_vault_dir
                                || (!this.vault_unlocked && VaultStore::open(&chosen).exists())
                            {
                                this.active_field = ActiveField::VaultPassphrase;
                            }
                            this.mark_dirty(cx);
                        });
                    }
                });
            }
        });
        self._browse_task = Some(task);
    }

    fn browse_startup_directory(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select Default Startup Directory".into()),
        });

        let task = cx.spawn(async move |weak, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await
                && let Some(chosen) = paths.into_iter().next()
            {
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            let display = chosen.to_string_lossy().into_owned();
                            this.startup_dir_buf.set_text(display.clone());
                            this.draft.startup_directory = Some(display);
                            this.mark_dirty(cx);
                        });
                    }
                });
            }
        });
        self._browse_task = Some(task);
    }

    fn add_draft_trigger(&mut self, cx: &mut Context<Self>) {
        let pattern = self.trigger_pattern_buf.text().trim().to_string();
        if pattern.is_empty() {
            self.trigger_error = Some("Enter a regular expression pattern".to_string());
            self.active_field = ActiveField::TriggerPattern;
            cx.notify();
            return;
        }
        if let Err(err) = fjord_term::validate_trigger_regex(&pattern) {
            self.trigger_error = Some(err);
            self.active_field = ActiveField::TriggerPattern;
            cx.notify();
            return;
        }
        let name = self.trigger_name_buf.text().trim().to_string();
        let name = if name.is_empty() {
            pattern.chars().take(32).collect()
        } else {
            name
        };
        let action = self.trigger_action_draft.clone();
        let color = if action == "highlight" {
            Some(self.trigger_color_draft.clone())
        } else {
            None
        };
        self.draft.output_triggers.push(OutputTriggerConfig {
            name,
            pattern,
            action,
            color,
            enabled: true,
        });
        self.trigger_name_buf.clear();
        self.trigger_pattern_buf.clear();
        self.trigger_error = None;
        self.mark_dirty(cx);
    }

    fn refresh_known_hosts(&mut self, cx: &mut Context<Self>) {
        match list_known_hosts() {
            Ok(list) => {
                self.known_hosts_entries = list;
                self.known_hosts_error = None;
            }
            Err(err) => {
                self.known_hosts_error = Some(err);
            }
        }
        cx.notify();
    }

    fn remove_known_host_entry(&mut self, line: usize, cx: &mut Context<Self>) {
        match remove_known_host_line(line) {
            Ok(()) => {
                self.status_note = Some(format!("Removed known_hosts entry at line {line}"));
                self.refresh_known_hosts(cx);
            }
            Err(err) => {
                self.known_hosts_error = Some(err);
                cx.notify();
            }
        }
    }

    fn active_field_state(&self) -> Option<(&TextFieldState, bool)> {
        match self.active_field {
            ActiveField::None => None,
            ActiveField::CustomFont => Some((&self.custom_font_buf, false)),
            ActiveField::StartupDirectory => Some((&self.startup_dir_buf, false)),
            ActiveField::TriggerName => Some((&self.trigger_name_buf, false)),
            ActiveField::TriggerPattern => Some((&self.trigger_pattern_buf, false)),
            ActiveField::SyncFolder => Some((&self.sync_path_buf, false)),
            ActiveField::VaultPassphrase => Some((&self.vault_passphrase_buf, true)),
            ActiveField::DeviceName => Some((&self.device_name_buf, false)),
            ActiveField::DefaultSshUser => Some((&self.default_user_buf, false)),
            ActiveField::DefaultSshProxy => Some((&self.default_ssh_proxy_buf, false)),
            ActiveField::KnownHostsFilter => Some((&self.known_hosts_filter_buf, false)),
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        if let Some(action_id) = self.recording_keybinding {
            if key == "escape" && !mods.platform && !mods.control && !mods.alt {
                self.recording_keybinding = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if let Some(recorded) = format_recorded_keystroke(event) {
                if let Some(spec) = KEYBINDING_SPECS.iter().find(|s| s.id == action_id) {
                    if recorded == spec.default_key() {
                        self.draft.keybindings.remove(action_id);
                    } else {
                        self.draft.keybindings.insert(action_id.to_string(), recorded);
                    }
                    self.recording_keybinding = None;
                    self.mark_dirty(cx);
                }
            } else {
                self.status_note = Some(
                    "Include Cmd/Ctrl/Option (or use a function key) for custom shortcuts."
                        .to_string(),
                );
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        // Cmd+S / Ctrl+S saves settings directly.
        let is_save_shortcut = key == "s"
            && ((cfg!(target_os = "macos") && mods.platform)
                || (!cfg!(target_os = "macos") && mods.control));
        if is_save_shortcut {
            self.save_all(cx);
            cx.stop_propagation();
            return;
        }

        if key == "escape" {
            self.vault_passphrase_buf.zeroize();
            cx.emit(SettingsEvent::Close);
            cx.stop_propagation();
            return;
        }

        if key == "enter" && self.active_field == ActiveField::VaultPassphrase {
            self.submit_vault_unlock(cx);
            cx.stop_propagation();
            return;
        }
        if key == "enter"
            && matches!(
                self.active_field,
                ActiveField::TriggerName | ActiveField::TriggerPattern
            )
        {
            self.add_draft_trigger(cx);
            cx.stop_propagation();
            return;
        }

        if let Some((field, masked)) = self.active_field_state() {
            let field = field.clone();
            let is_pass = self.active_field == ActiveField::VaultPassphrase;
            let is_sync = self.active_field == ActiveField::SyncFolder;
            let is_proxy = self.active_field == ActiveField::DefaultSshProxy;
            let is_kh_filter = self.active_field == ActiveField::KnownHostsFilter;
            let outcome = field.handle_key_down(event, masked, cx);
            if outcome.handled {
                if outcome.text_changed {
                    if is_pass || is_sync {
                        self.vault_error = None;
                    }
                    if is_proxy {
                        self.ssh_proxy_error = None;
                    }
                    if is_pass || is_kh_filter {
                        cx.notify();
                    } else {
                        self.mark_dirty(cx);
                    }
                } else {
                    cx.notify();
                }
                cx.stop_propagation();
            }
        }
    }

    fn render_nav_item(
        &self,
        label: &'static str,
        target: SettingsSection,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let active = self.section == target;
        div()
            .id(SharedString::from(format!("settings-nav-{label}")))
            .px(px(10.0))
            .py(px(7.0))
            .rounded(px(6.0))
            .bg(if active {
                theme.button_hover_bg
            } else {
                gpui::transparent_black()
            })
            .text_size(px(12.5))
            .text_color(if active {
                theme.text_primary
            } else {
                theme.text_secondary
            })
            .cursor_pointer()
            .hover(|h| h.bg(theme.tab_hover_bg).text_color(theme.text_primary))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.section = target;
                    this.active_field = ActiveField::None;
                    this.recording_keybinding = None;
                    this.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(label)
            .into_any_element()
    }

    fn render_text_input(
        &self,
        id: &'static str,
        field_state: &TextFieldState,
        placeholder: &'static str,
        field: ActiveField,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = &self.theme;
        let focused = self.active_field == field;
        let weak = cx.entity().downgrade();
        render_text_field(
            id,
            field_state,
            placeholder,
            focused,
            TextFieldStyle {
                font_family: self.ui_font_family.clone(),
                font_size: px(12.0),
                height: px(32.0),
                padding_x: px(10.0),
                radius: px(6.0),
                bg: theme.chrome_bg,
                border: theme.tab_border,
                focused_border: theme.accent,
                text_color: theme.text_primary,
                placeholder_color: theme.text_muted,
                caret_color: theme.accent,
                selection_bg: theme.accent.opacity(0.32),
                masked: false,
            },
            move |window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.active_field = field;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    });
                }
            },
        )
    }

}

fn swatch_dot(hex: u32) -> impl IntoElement {
    div().w(px(7.0)).h(px(7.0)).rounded_full().bg(rgb(hex))
}

impl Render for SettingsModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let nav_appearance = self.render_nav_item("Appearance", SettingsSection::Appearance, cx);
        let nav_terminal = self.render_nav_item("Terminal", SettingsSection::Terminal, cx);
        let nav_keybindings = self.render_nav_item("Keybindings", SettingsSection::Keybindings, cx);
        let nav_vault = self.render_nav_item("Vault & Sync", SettingsSection::Vault, cx);
        let nav_ssh = self.render_nav_item("SSH & Agent", SettingsSection::Ssh, cx);
        let nav_sftp = self.render_nav_item("SFTP", SettingsSection::Sftp, cx);
        let nav_mcp = self.render_nav_item("MCP Server", SettingsSection::Mcp, cx);
        let nav_updates = self.render_nav_item("Updates", SettingsSection::Updates, cx);

        let body = match self.section {
            SettingsSection::Appearance => self.render_appearance(cx),
            SettingsSection::Terminal => self.render_terminal(window, cx),
            SettingsSection::Keybindings => self.render_keybindings(cx),
            SettingsSection::Vault => self.render_vault(cx),
            SettingsSection::Ssh => self.render_ssh(cx),
            SettingsSection::Sftp => self.render_sftp(cx),
            SettingsSection::Mcp => self.render_mcp(cx),
            SettingsSection::Updates => self.render_updates(cx),
        };

        let section_title = match self.section {
            SettingsSection::Appearance => "Appearance",
            SettingsSection::Terminal => "Terminal",
            SettingsSection::Keybindings => "Keybindings",
            SettingsSection::Vault => "Vault & Sync",
            SettingsSection::Ssh => "SSH & Agent",
            SettingsSection::Sftp => "SFTP",
            SettingsSection::Mcp => "MCP Server",
            SettingsSection::Updates => "Updates",
        };

        div()
            .id("settings-full-view")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .bg(theme.modal_bg())
            .font_family(self.ui_font_family.clone())
            .flex()
            .flex_col()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            // Distinct full-width Header clearly separated from the content pane
            .child(
                div()
                    .flex_none()
                    .h(px(52.0))
                    .px(px(24.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_b_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .text_color(theme.text_primary)
                                    .child("Settings"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_muted)
                                    .child("/"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_secondary)
                                    .child(section_title),
                            ),
                    )
                    .child(
                        div()
                            .id("settings-close-btn")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_, _, _, cx| {
                                    cx.emit(SettingsEvent::Close);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Close"),
                    ),
            )
            // Full-height two-column body with left nav rail and spacious scrollable content
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_none()
                            .w(px(210.0))
                            .h_full()
                            .bg(theme.chrome_bg)
                            .border_r_1()
                            .border_color(theme.modal_border())
                            .p(px(14.0))
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(nav_appearance)
                            .child(nav_terminal)
                            .child(nav_keybindings)
                            .child(nav_vault)
                            .child(nav_ssh)
                            .child(nav_sftp)
                            .child(nav_mcp)
                            .child(nav_updates),
                    )
                    .child(
                        div()
                            .id("settings-scroll-body")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .bg(theme.modal_bg())
                            .overflow_y_scroll()
                            .restrict_scroll_to_axis()
                            .track_scroll(&self.scroll_handle)
                            .px(px(28.0))
                            .py(px(24.0))
                            .child(
                                div()
                                    .w_full()
                                    .max_w(px(860.0))
                                    .min_w_0()
                                    .child(body),
                            ),
                    ),
            )
            // Distinct full-width Footer bar with explicit Cancel / Save buttons
            .child(
                div()
                    .flex_none()
                    .px(px(24.0))
                    .py(px(12.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_t_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .text_size(px(12.0))
                            .when(self.dirty, |el| {
                                el.child(
                                    div()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .rounded_full()
                                        .bg(theme.accent),
                                )
                                .child(
                                    div()
                                        .text_color(theme.text_secondary)
                                        .child("Unsaved changes"),
                                )
                            })
                            .when(!self.dirty, |el| {
                                el.text_color(theme.text_muted)
                                    .child(self.status_note.clone().unwrap_or_default())
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .id("settings-cancel-btn")
                                    .px(px(14.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.modal_card_bg())
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|_, _, _, cx| {
                                            cx.emit(SettingsEvent::Close);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("settings-save-btn")
                                    .px(px(18.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .text_size(px(12.0))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .hover(|h| h.opacity(0.9))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.save_all(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Save"),
                            ),
                    ),
            )
    }
}
