//! Settings view overlay with Appearance (Window Theme & Terminal Color Scheme), Terminal,
//! Vault & Sync, and SSH sections. Edits stay in a draft until the user clicks Save.

use std::path::PathBuf;

use fjord_ssh::agent::{AgentStatus, detect_agent_status};
use fjord_vault::{
    LocalAppConfig, VaultStore, current_os_id, custom_themes_dir, expand_user_path,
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
    ColorScheme, Theme, UI_THEMES, load_all_color_schemes, resolve_startup_mono_font_family,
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
    },
    /// User unlocked or initialized a vault directly from Vault & Sync settings.
    VaultDirUpdated(Box<LocalAppConfig>),
    SchemesReloaded(Vec<ColorScheme>),
    ImportSshConfig,
    OpenSetupScreen,
    CheckUpdates(UpdateChannel),
    InstallUpdate(UpdateChannel),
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
    SyncFolder,
    VaultPassphrase,
    DefaultSshUser,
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
    draft: LocalAppConfig,
    dirty: bool,
    schemes: Vec<ColorScheme>,
    mono_fonts: Vec<String>,
    all_fonts: Vec<String>,
    agent_status: AgentStatus,
    sidebar: Entity<VaultSidebar>,
    _sidebar_sub: Subscription,
    vault_unlocked: bool,

    custom_font_buf: TextFieldState,
    sync_path_buf: TextFieldState,
    vault_passphrase_buf: TextFieldState,
    vault_error: Option<String>,
    default_user_buf: TextFieldState,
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
            if matches!(ev, SidebarEvent::VaultChanged) {
                this.vault_unlocked = sb.read(cx).is_unlocked();
                if this.vault_unlocked {
                    this.vault_error = None;
                }
                cx.notify();
            }
        });
        let custom_font_buf =
            TextFieldState::with_text(config.font_family.clone().unwrap_or_default());
        let sync_path_buf =
            TextFieldState::with_text(config.vault_dir.to_string_lossy().into_owned());
        let default_user_buf =
            TextFieldState::with_text(config.default_ssh_user.clone().unwrap_or_default());
        let agent_status = detect_agent_status();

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
            draft: config,
            dirty: false,
            schemes,
            mono_fonts,
            all_fonts,
            agent_status,
            sidebar,
            _sidebar_sub: sidebar_sub,
            vault_unlocked,
            custom_font_buf,
            sync_path_buf,
            vault_passphrase_buf: TextFieldState::new(),
            vault_error: None,
            default_user_buf,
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
        let expanded = expand_user_path(&self.sync_path_buf.text());
        if expanded.as_os_str().is_empty() {
            self.vault_error = Some("Enter or browse for a sync folder path".to_string());
            self.active_field = ActiveField::SyncFolder;
            cx.notify();
            return false;
        }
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

        let expanded = expand_user_path(&self.sync_path_buf.text());
        if !expanded.as_os_str().is_empty() {
            self.draft.vault_dir = expanded;
        }

        let trimmed_user = self.default_user_buf.text().trim().to_string();
        self.draft.default_ssh_user = if trimmed_user.is_empty() {
            None
        } else {
            Some(trimmed_user)
        };

        let sync_folder_changed = self.draft.vault_dir != self.initial_vault_dir;
        let _ = self.draft.save();
        self.dirty = false;

        cx.emit(SettingsEvent::Save {
            config: Box::new(self.draft.clone()),
            sync_folder_changed,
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

    fn active_field_state(&self) -> Option<(&TextFieldState, bool)> {
        match self.active_field {
            ActiveField::None => None,
            ActiveField::CustomFont => Some((&self.custom_font_buf, false)),
            ActiveField::SyncFolder => Some((&self.sync_path_buf, false)),
            ActiveField::VaultPassphrase => Some((&self.vault_passphrase_buf, true)),
            ActiveField::DefaultSshUser => Some((&self.default_user_buf, false)),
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

        if let Some((field, masked)) = self.active_field_state() {
            let field = field.clone();
            let is_pass = self.active_field == ActiveField::VaultPassphrase;
            let is_sync = self.active_field == ActiveField::SyncFolder;
            let outcome = field.handle_key_down(event, masked, cx);
            if outcome.handled {
                if outcome.text_changed {
                    if is_pass || is_sync {
                        self.vault_error = None;
                    }
                    if is_pass {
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

    fn render_ui_theme_grid(
        &self,
        target: AppearanceTarget,
        selected_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let theme = self.theme.clone();
        let id_prefix: &'static str = match target {
            AppearanceTarget::MainWindow => "set-ui-main",
            AppearanceTarget::Sftp => "set-ui-sftp",
            AppearanceTarget::Settings => "set-ui-settings",
        };
        let mut ui_rows = Vec::new();
        for (row_idx, chunk) in UI_THEMES.chunks(3).enumerate() {
            let mut cells = Vec::new();
            for (col_idx, ui) in chunk.iter().enumerate() {
                let idx = row_idx * 3 + col_idx;
                let ui_id = ui.id.to_string();
                let selected = selected_id == Some(ui.id);
                let t = theme.clone();
                cells.push(
                    div()
                        .id((id_prefix, idx))
                        .flex_1()
                        .min_w_0()
                        .p(px(9.0))
                        .rounded(px(7.0))
                        .bg(if selected {
                            t.button_hover_bg
                        } else {
                            t.chrome_bg
                        })
                        .border_1()
                        .border_color(if selected { t.accent } else { t.tab_border })
                        .cursor_pointer()
                        .hover(|h| h.bg(t.tab_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                match target {
                                    AppearanceTarget::MainWindow => {
                                        this.draft.ui_theme = ui_id.clone();
                                    }
                                    AppearanceTarget::Sftp => {
                                        this.draft.sftp_theme = Some(ui_id.clone());
                                    }
                                    AppearanceTarget::Settings => {
                                        this.draft.settings_theme = Some(ui_id.clone());
                                    }
                                }
                                this.preview_theme(cx);
                                cx.stop_propagation();
                            }),
                        )
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .min_w_0()
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(t.text_primary)
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .child(ui.name),
                                        )
                                        .when(ui.is_light, |el| {
                                            el.child(
                                                div()
                                                    .flex_none()
                                                    .px(px(5.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.badge_bg)
                                                    .border_1()
                                                    .border_color(t.chrome_border)
                                                    .text_size(px(9.0))
                                                    .text_color(t.text_secondary)
                                                    .child("Light"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_chrome))
                                                .border_1()
                                                .border_color(t.tab_border),
                                        )
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_surface))
                                                .border_1()
                                                .border_color(t.tab_border),
                                        )
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_accent)),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(t.text_muted)
                                .child(ui.description),
                        ),
                );
            }
            let mut pad = 0usize;
            while cells.len() < 3 {
                cells.push(
                    div()
                        .id((id_prefix, 100 + row_idx * 3 + pad))
                        .flex_1()
                        .min_w_0(),
                );
                pad += 1;
            }
            ui_rows.push(
                div()
                    .flex()
                    .w_full()
                    .gap(px(8.0))
                    .children(cells)
                    .into_any_element(),
            );
        }
        ui_rows
    }

    fn render_match_main_card(
        &self,
        target: AppearanceTarget,
        is_matching: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let t = self.theme.clone();
        let main_ui = UI_THEMES
            .iter()
            .find(|u| u.id == self.draft.ui_theme)
            .unwrap_or(&UI_THEMES[0]);
        let id: &'static str = match target {
            AppearanceTarget::Sftp => "set-sftp-match-main",
            AppearanceTarget::Settings => "set-settings-match-main",
            AppearanceTarget::MainWindow => "set-main-match-main",
        };
        div()
            .id(id)
            .w_full()
            .px(px(11.0))
            .py(px(9.0))
            .rounded(px(7.0))
            .bg(if is_matching {
                t.button_hover_bg
            } else {
                t.chrome_bg
            })
            .border_1()
            .border_color(if is_matching { t.accent } else { t.tab_border })
            .cursor_pointer()
            .hover(|h| h.bg(t.tab_hover_bg))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    match target {
                        AppearanceTarget::Sftp => this.draft.sftp_theme = None,
                        AppearanceTarget::Settings => this.draft.settings_theme = None,
                        AppearanceTarget::MainWindow => {}
                    }
                    this.preview_theme(cx);
                    cx.stop_propagation();
                }),
            )
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.text_primary)
                                    .child("Match Main Window"),
                            )
                            .child(
                                div()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(t.badge_bg)
                                    .border_1()
                                    .border_color(t.chrome_border)
                                    .text_size(px(9.5))
                                    .text_color(t.text_secondary)
                                    .child(main_ui.name),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(t.text_muted)
                            .child("Automatically follow the Main Window & Terminal theme"),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(3.0))
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_chrome))
                            .border_1()
                            .border_color(t.tab_border),
                    )
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_surface))
                            .border_1()
                            .border_color(t.tab_border),
                    )
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_accent)),
                    ),
            )
            .into_any_element()
    }

    fn render_sftp_preview(&self, sftp_theme: &Theme, preview_mono: SharedString) -> AnyElement {
        let sftp_name = UI_THEMES
            .iter()
            .find(|u| u.id == sftp_theme.ui_theme_id)
            .map(|u| u.name)
            .unwrap_or("Slate");
        let is_override = self.draft.sftp_theme.is_some();
        let row_item = |icon: &'static str,
                        name: &'static str,
                        size: &'static str,
                        selected: bool,
                        is_dir: bool| {
            div()
                .h(px(23.0))
                .px(px(8.0))
                .bg(if selected {
                    sftp_theme.tab_active_bg
                } else {
                    sftp_theme.modal_bg()
                })
                .border_b_1()
                .border_color(sftp_theme.chrome_border)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(if is_dir {
                                    sftp_theme.accent
                                } else {
                                    sftp_theme.text_muted
                                })
                                .child(icon),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(sftp_theme.text_primary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(name),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .font_family(preview_mono.clone())
                        .text_size(px(10.0))
                        .text_color(sftp_theme.text_muted)
                        .child(size),
                )
        };

        div()
            .w_full()
            .rounded(px(9.0))
            .overflow_hidden()
            .border_1()
            .border_color(sftp_theme.modal_border())
            .bg(sftp_theme.modal_bg())
            .flex()
            .flex_col()
            // Top SFTP toolbar
            .child(
                div()
                    .w_full()
                    .h(px(32.0))
                    .px(px(10.0))
                    .bg(sftp_theme.modal_sidebar_bg())
                    .border_b_1()
                    .border_color(sftp_theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(sftp_theme.status_active),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(sftp_theme.text_primary)
                                    .child("SFTP · prod-eu-01"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(sftp_theme.text_muted)
                            .child(if is_override {
                                format!("{sftp_name} (Override)")
                            } else {
                                format!("{sftp_name} (Match Main)")
                            }),
                    ),
            )
            // Dual-pane file lists
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    // Remote pane
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .border_r_1()
                            .border_color(sftp_theme.modal_border())
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .h(px(26.0))
                                    .px(px(8.0))
                                    .bg(sftp_theme.modal_card_bg())
                                    .border_b_1()
                                    .border_color(sftp_theme.chrome_border)
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(9.5))
                                            .text_color(sftp_theme.accent)
                                            .child("REMOTE"),
                                    )
                                    .child(
                                        div()
                                            .font_family(preview_mono.clone())
                                            .text_size(px(10.0))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("/var/www/app"),
                                    ),
                            )
                            .child(row_item("▸", "releases", "—", false, true))
                            .child(row_item("▸", "shared", "—", false, true))
                            .child(row_item("·", "docker-compose.yml", "4.2 KB", true, false))
                            .child(row_item("·", ".env.production", "1.1 KB", false, false)),
                    )
                    // Local pane
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .h(px(26.0))
                                    .px(px(8.0))
                                    .bg(sftp_theme.modal_card_bg())
                                    .border_b_1()
                                    .border_color(sftp_theme.chrome_border)
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(9.5))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("LOCAL"),
                                    )
                                    .child(
                                        div()
                                            .font_family(preview_mono.clone())
                                            .text_size(px(10.0))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("~/Projects/app"),
                                    ),
                            )
                            .child(row_item("▸", "dist", "—", false, true))
                            .child(row_item("▸", "src", "—", false, true))
                            .child(row_item("·", "Cargo.toml", "2.4 KB", false, false))
                            .child(row_item("·", "release.tar.gz", "18.6 MB", false, false)),
                    ),
            )
            // Bottom queue/log bar
            .child(
                div()
                    .h(px(24.0))
                    .px(px(10.0))
                    .bg(sftp_theme.modal_sidebar_bg())
                    .border_t_1()
                    .border_color(sftp_theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .text_size(px(10.0))
                            .child(
                                div()
                                    .text_color(sftp_theme.text_primary)
                                    .child("Transfer Queue (0)"),
                            )
                            .child(
                                div()
                                    .text_color(sftp_theme.text_muted)
                                    .child("Activity Log"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(sftp_theme.text_muted)
                            .child("Connected · SFTP v3"),
                    ),
            )
            .into_any_element()
    }

    fn render_appearance(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let main_theme = Theme::compose(
            &self.draft.ui_theme,
            &self.draft.color_scheme,
            &self.schemes,
        );
        let sftp_theme = Theme::resolve_surface(
            self.draft.sftp_theme.as_deref(),
            &self.draft.ui_theme,
            &self.draft.color_scheme,
            &self.schemes,
        );
        let themes_dir = custom_themes_dir().to_string_lossy().into_owned();

        let active_ui_name = UI_THEMES
            .iter()
            .find(|u| u.id == self.draft.ui_theme)
            .map(|u| u.name)
            .unwrap_or("Slate");
        let active_scheme_name = self
            .schemes
            .iter()
            .find(|s| s.id == self.draft.color_scheme)
            .map(|s| s.name.as_str())
            .unwrap_or("Slate Dark");
        let sftp_override_name = self
            .draft
            .sftp_theme
            .as_deref()
            .and_then(|id| UI_THEMES.iter().find(|u| u.id == id).map(|u| u.name));
        let settings_override_name = self
            .draft
            .settings_theme
            .as_deref()
            .and_then(|id| UI_THEMES.iter().find(|u| u.id == id).map(|u| u.name));

        let preview_mono: SharedString = self
            .draft
            .font_family
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| self.mono_fonts.first().cloned())
            .unwrap_or_else(|| resolve_startup_mono_font_family(None))
            .into();

        // Top 3-tab surface switcher: Main Window & Terminal | SFTP Browser | Settings
        let surface_tab = |id: &'static str,
                           target: AppearanceTarget,
                           title: &'static str,
                           subtitle: String,
                           has_override: bool,
                           cx: &mut Context<Self>| {
            let active = self.appearance_target == target;
            let t = theme.clone();
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .px(px(11.0))
                .py(px(8.0))
                .rounded(px(7.0))
                .bg(if active {
                    t.button_hover_bg
                } else {
                    t.modal_card_bg()
                })
                .border_1()
                .border_color(if active { t.accent } else { t.modal_border() })
                .cursor_pointer()
                .hover(|h| h.bg(t.tab_hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.appearance_target = target;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.text_primary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(title),
                        )
                        .when(has_override, |el| {
                            el.child(
                                div()
                                    .flex_none()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(t.accent),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(10.0))
                        .text_color(if active {
                            t.text_secondary
                        } else {
                            t.text_muted
                        })
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(subtitle),
                )
        };

        let surface_switcher = div()
            .w_full()
            .flex()
            .gap(px(8.0))
            .child(surface_tab(
                "appearance-tab-main",
                AppearanceTarget::MainWindow,
                "Main Window & Terminal",
                format!("{active_ui_name} · {active_scheme_name}"),
                false,
                cx,
            ))
            .child(surface_tab(
                "appearance-tab-sftp",
                AppearanceTarget::Sftp,
                "SFTP Browser",
                sftp_override_name
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Match Main".to_string()),
                sftp_override_name.is_some(),
                cx,
            ))
            .child(surface_tab(
                "appearance-tab-settings",
                AppearanceTarget::Settings,
                "Settings",
                settings_override_name
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Match Main".to_string()),
                settings_override_name.is_some(),
                cx,
            ));

        let content: AnyElement = match self.appearance_target {
            AppearanceTarget::MainWindow => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::MainWindow,
                    Some(self.draft.ui_theme.as_str()),
                    cx,
                );

                let mut scheme_rows = Vec::new();
                for (row_idx, chunk) in self.schemes.chunks(3).enumerate() {
                    let mut cells = Vec::new();
                    for (col_idx, scheme) in chunk.iter().enumerate() {
                        let idx = row_idx * 3 + col_idx;
                        let scheme_id = scheme.id.clone();
                        let selected = self.draft.color_scheme == scheme.id;
                        let t = theme.clone();
                        let p = &scheme.palette;

                        cells.push(
                            div()
                                .id(("set-scheme", idx))
                                .flex_1()
                                .min_w_0()
                                .p(px(8.0))
                                .rounded(px(7.0))
                                .bg(if selected {
                                    t.button_hover_bg
                                } else {
                                    t.chrome_bg
                                })
                                .border_1()
                                .border_color(if selected { t.accent } else { t.tab_border })
                                .cursor_pointer()
                                .hover(|h| h.bg(t.tab_hover_bg))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.draft.color_scheme = scheme_id.clone();
                                        this.preview_theme(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .flex()
                                .flex_col()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .h(px(22.0))
                                        .px(px(6.0))
                                        .rounded(px(4.0))
                                        .bg(rgb(p.background.to_hex()))
                                        .border_1()
                                        .border_color(t.chrome_border)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(rgb(p.foreground.to_hex()))
                                                .child("$_"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(3.0))
                                                .child(swatch_dot(p.ansi[1].to_hex()))
                                                .child(swatch_dot(p.ansi[2].to_hex()))
                                                .child(swatch_dot(p.ansi[3].to_hex()))
                                                .child(swatch_dot(p.ansi[4].to_hex()))
                                                .child(swatch_dot(p.ansi[5].to_hex()))
                                                .child(swatch_dot(p.ansi[6].to_hex())),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(t.text_primary)
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .child(scheme.name.clone()),
                                        )
                                        .when(scheme.is_custom, |el| {
                                            el.child(
                                                div()
                                                    .text_size(px(9.0))
                                                    .text_color(t.accent)
                                                    .child("JSON"),
                                            )
                                        }),
                                ),
                        );
                    }
                    while cells.len() < 3 {
                        cells.push(
                            div()
                                .id(("set-scheme-pad", row_idx * 10 + cells.len()))
                                .flex_1(),
                        );
                    }
                    scheme_rows.push(div().flex().w_full().gap(px(8.0)).children(cells));
                }

                let p = &main_theme.terminal_palette;
                let live_preview = div()
                    .w_full()
                    .rounded(px(9.0))
                    .overflow_hidden()
                    .border_1()
                    .border_color(main_theme.modal_border())
                    .flex()
                    .flex_col()
                    // Simulated Window Theme titlebar + pill tab strip
                    .child(
                        div()
                            .w_full()
                            .h(px(34.0))
                            .px(px(10.0))
                            .bg(main_theme.chrome_bg)
                            .border_b_1()
                            .border_color(main_theme.chrome_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .h(px(24.0))
                                            .px(px(9.0))
                                            .rounded(px(6.0))
                                            .bg(main_theme.pill_tab_active_bg())
                                            .border_1()
                                            .border_color(main_theme.pill_tab_active_border())
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(main_theme.status_active),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(main_theme.text_primary)
                                                    .child("fjord"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .h(px(24.0))
                                            .px(px(9.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(main_theme.accent),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(main_theme.text_secondary)
                                                    .child("prod-eu-01"),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(main_theme.text_muted)
                                    .child(format!("{active_ui_name} · {active_scheme_name}")),
                            ),
                    )
                    // Simulated rounded terminal pane card on matte canvas
                    .child(
                        div()
                            .w_full()
                            .p(px(8.0))
                            .bg(main_theme.pane_canvas_bg())
                            .child(
                                div()
                                    .w_full()
                                    .rounded(px(8.0))
                                    .overflow_hidden()
                                    .border_1()
                                    .border_color(main_theme.pane_border(true, true))
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .h(px(26.0))
                                            .px(px(10.0))
                                            .bg(main_theme.pane_header_bg(true))
                                            .border_b_1()
                                            .border_color(main_theme.pane_header_border(true))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .px(px(4.0))
                                                            .rounded(px(3.0))
                                                            .bg(main_theme.pane_icon_bg())
                                                            .border_1()
                                                            .border_color(
                                                                main_theme.pane_icon_border(),
                                                            )
                                                            .font_family(preview_mono.clone())
                                                            .text_size(px(9.0))
                                                            .text_color(main_theme.text_primary)
                                                            .child(">_"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(main_theme.text_primary)
                                                            .child("zsh"),
                                                    )
                                                    .child(
                                                        div()
                                                            .font_family(preview_mono.clone())
                                                            .text_size(px(10.5))
                                                            .text_color(main_theme.text_muted)
                                                            .child("~/Repositories/fjord"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(main_theme.status_active),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .px(px(12.0))
                                            .py(px(10.0))
                                            .bg(rgb(p.background.to_hex()))
                                            .font_family(preview_mono)
                                            .text_size(px(12.0))
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[2].to_hex()))
                                                            .child("➜"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[6].to_hex()))
                                                            .child("~/fjord"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[4].to_hex()))
                                                            .child("git:(main)"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.foreground.to_hex()))
                                                            .child("ssh prod-eu-01"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[2].to_hex()))
                                                            .child("✓"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.foreground.to_hex()))
                                                            .child("Authenticated via SSH Agent"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[3].to_hex()))
                                                            .child("14ms"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[6].to_hex()))
                                                            .child("deploy@prod-eu-01"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.ansi[8].to_hex()))
                                                            .child("~"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(rgb(p.foreground.to_hex()))
                                                            .child("$"),
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(7.0))
                                                            .h(px(13.0))
                                                            .bg(rgb(p.cursor.to_hex())),
                                                    ),
                                            ),
                                    ),
                            ),
                    );

                div()
                    .flex()
                    .flex_col()
                    .gap(px(18.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Live Preview"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Window chrome, tabs & terminal"),
                                    ),
                            )
                            .child(live_preview),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Main Window Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Default chrome, tab bar & sidebar"),
                                    ),
                            )
                            .children(ui_rows),
                    )
                    .child(
                        div()
                            .pt(px(12.0))
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(1.0))
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(theme.text_primary)
                                                    .child("Terminal Color Scheme"),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_muted)
                                                    .child("Terminal background & ANSI palette"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id("open-custom-themes-dir-btn")
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.chrome_bg)
                                                    .border_1()
                                                    .border_color(theme.tab_border)
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|_, _, _, cx| {
                                                            let dir = custom_themes_dir();
                                                            let _ = std::fs::create_dir_all(&dir);
                                                            cx.reveal_path(&dir);
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Open Folder"),
                                            )
                                            .child(
                                                div()
                                                    .id("reload-custom-themes-btn")
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.chrome_bg)
                                                    .border_1()
                                                    .border_color(theme.tab_border)
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.schemes =
                                                                load_all_color_schemes();
                                                            this.status_note = Some(format!(
                                                                "Loaded {} color schemes",
                                                                this.schemes.len()
                                                            ));
                                                            cx.emit(
                                                                SettingsEvent::SchemesReloaded(
                                                                    this.schemes.clone(),
                                                                ),
                                                            );
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Reload JSON"),
                                            ),
                                    ),
                            )
                            .children(scheme_rows)
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!("Custom *.json themes folder: {themes_dir}")),
                            ),
                    )
                    .into_any_element()
            }
            AppearanceTarget::Sftp => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::Sftp,
                    self.draft.sftp_theme.as_deref(),
                    cx,
                );
                let match_card = self.render_match_main_card(
                    AppearanceTarget::Sftp,
                    self.draft.sftp_theme.is_none(),
                    cx,
                );
                let sftp_preview = self.render_sftp_preview(&sftp_theme, preview_mono);

                div()
                    .flex()
                    .flex_col()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("SFTP Browser Preview"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Applied live to all open SFTP tabs"),
                                    ),
                            )
                            .child(sftp_preview),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("SFTP File Browser Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Pick Daylight or Paper for bright file lists"),
                                    ),
                            )
                            .child(match_card)
                            .children(ui_rows),
                    )
                    .into_any_element()
            }
            AppearanceTarget::Settings => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::Settings,
                    self.draft.settings_theme.as_deref(),
                    cx,
                );
                let match_card = self.render_match_main_card(
                    AppearanceTarget::Settings,
                    self.draft.settings_theme.is_none(),
                    cx,
                );

                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Settings & Connection Manager Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Changes apply immediately to this view"),
                                    ),
                            )
                            .child(match_card)
                            .children(ui_rows),
                    )
                    .into_any_element()
            }
        };

        div()
            .flex()
            .flex_col()
            .gap(px(16.0))
            .pb(px(16.0))
            .child(surface_switcher)
            .child(content)
            .into_any_element()
    }

    fn render_terminal(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let font_size = self.draft.font_size;
        let line_height = self.draft.line_height.clamp(1.0, 1.8);
        let ligatures = self.draft.font_ligatures;

        let custom_font_raw = self.custom_font_buf.text();
        let active_font_name = custom_font_raw.trim();
        let preview_font: SharedString = if !active_font_name.is_empty()
            && self.all_fonts.iter().any(|f| f == active_font_name)
        {
            active_font_name.to_string().into()
        } else if let Some(first) = self.mono_fonts.first() {
            first.clone().into()
        } else {
            "Menlo".into()
        };
        let custom_font_installed = active_font_name.is_empty()
            || self.all_fonts.iter().any(|f| f == active_font_name);

        let preview_palette = self
            .schemes
            .iter()
            .find(|s| s.id == self.draft.color_scheme)
            .or_else(|| self.schemes.first())
            .map(|s| s.palette.clone())
            .unwrap_or_else(fjord_term::TerminalPalette::slate_dark);
        let preview_weight = parse_font_weight(&self.draft.font_weight);
        let preview_line_h = px((font_size * 1.2 * line_height).ceil());

        let mut font_pills = Vec::new();
        for (idx, font_name) in self.mono_fonts.iter().enumerate() {
            let selected = if active_font_name.is_empty() {
                idx == 0
            } else {
                active_font_name == font_name
            };
            let name_clone = font_name.clone();
            let t = theme.clone();
            font_pills.push(
                div()
                    .id(("set-font", idx))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.custom_font_buf.set_text(name_clone.clone());
                            this.draft.font_family = Some(name_clone.clone());
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(font_name.clone()),
            );
        }

        let size_presets: [f32; 6] = [11.0, 12.0, 13.0, 14.0, 15.0, 16.0];
        let mut size_preset_pills = Vec::new();
        for (idx, preset) in size_presets.into_iter().enumerate() {
            let selected = (font_size - preset).abs() < 0.05;
            let t = theme.clone();
            size_preset_pills.push(
                div()
                    .id(("set-size-preset", idx))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.0))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.font_size = preset;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(format!("{}", preset as u32)),
            );
        }

        let lh_presets = [(1.00f32, "Tight 1.0"), (1.25f32, "Crisp 1.25"), (1.40f32, "Relaxed 1.4")];
        let mut lh_preset_pills = Vec::new();
        for (idx, (val, label)) in lh_presets.into_iter().enumerate() {
            let selected = (line_height - val).abs() < 0.02;
            let t = theme.clone();
            lh_preset_pills.push(
                div()
                    .id(("set-lh-preset", idx))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.0))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.line_height = val;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let weights = [
            ("light", "Light"),
            ("normal", "Regular"),
            ("medium", "Medium"),
            ("semibold", "Semibold"),
        ];
        let mut weight_pills = Vec::new();
        for (idx, (id, label)) in weights.into_iter().enumerate() {
            let selected = self.draft.font_weight == id;
            let id_str = id.to_string();
            let t = theme.clone();
            weight_pills.push(
                div()
                    .id(("set-weight", idx))
                    .px(px(11.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.font_weight = id_str.clone();
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let scrollback_presets: [(usize, &str); 4] = [
            (2_000, "2,000"),
            (10_000, "10,000"),
            (25_000, "25,000"),
            (50_000, "50,000"),
        ];
        let mut scrollback_pills = Vec::new();
        for (idx, (lines, label)) in scrollback_presets.into_iter().enumerate() {
            let selected = self.draft.scrollback_lines == lines;
            let t = theme.clone();
            scrollback_pills.push(
                div()
                    .id(("set-scrollback", idx))
                    .px(px(11.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.scrollback_lines = lines;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let cursors = [
            ("block", "Block"),
            ("beam", "Beam"),
            ("underline", "Underline"),
        ];
        let mut cursor_pills = Vec::new();
        for (idx, (id, label)) in cursors.into_iter().enumerate() {
            let selected = self.draft.cursor_style == id;
            let id_str = id.to_string();
            let t = theme.clone();
            cursor_pills.push(
                div()
                    .id(("set-cursor", idx))
                    .px(px(12.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.cursor_style = id_str.clone();
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let custom_font_input = self.render_text_input(
            "settings-custom-font-input",
            &self.custom_font_buf,
            "Type any installed system font (e.g. SF Mono, Cascadia Mono, Menlo, JetBrains Mono)",
            ActiveField::CustomFont,
            cx,
        );

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(16.0))
            // Live font & color preview card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Live Preview"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!(
                                        "{} · {:.1} px · {:.2}× line height",
                                        preview_font, font_size, line_height
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(7.0))
                            .bg(rgb(preview_palette.background.to_hex()))
                            .border_1()
                            .border_color(theme.tab_border)
                            .font_family(preview_font)
                            .font_weight(preview_weight)
                            .text_size(px(font_size))
                            .line_height(preview_line_h)
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[2].to_hex()))
                                            .child("➜"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[6].to_hex()))
                                            .child("fjord"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[4].to_hex()))
                                            .child("git:("),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[1].to_hex()))
                                            .child("main"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[4].to_hex()))
                                            .child(")"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[3].to_hex()))
                                            .child("✗"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.foreground.to_hex()))
                                            .child("cargo run -p fjord-app"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[2].to_hex()))
                                            .child("  Finished"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.foreground.to_hex()))
                                            .child("`dev` profile [optimized + debuginfo] in 0.19s"),
                                    ),
                            ),
                    ),
            )
            // Monospace Font Family
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Font Family"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(if custom_font_installed {
                                        theme.status_active
                                    } else {
                                        rgb(0xe5c07b).into()
                                    })
                                    .child(if active_font_name.is_empty() {
                                        "Auto-selected"
                                    } else if custom_font_installed {
                                        "Installed"
                                    } else {
                                        "Not found (will use fallback)"
                                    }),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap(px(6.0)).children(font_pills))
                    .child(custom_font_input),
            )
            // Font Size
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Font Size (integer sizes are sharpest)"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("font-dec-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.font_size =
                                                (this.draft.font_size - 0.5).clamp(8.0, 32.0);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("−"),
                            )
                            .child(
                                div()
                                    .w(px(54.0))
                                    .flex()
                                    .justify_center()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child(format!("{font_size:.1} px")),
                            )
                            .child(
                                div()
                                    .id("font-inc-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.font_size =
                                                (this.draft.font_size + 0.5).clamp(8.0, 32.0);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+"),
                            )
                            .children(size_preset_pills),
                    ),
            )
            // Line Height
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Line Height"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("lh-dec-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let next = ((this.draft.line_height - 0.05) * 20.0)
                                                .round()
                                                / 20.0;
                                            this.draft.line_height = next.clamp(1.0, 1.8);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("−"),
                            )
                            .child(
                                div()
                                    .w(px(48.0))
                                    .flex()
                                    .justify_center()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child(format!("{line_height:.2}×")),
                            )
                            .child(
                                div()
                                    .id("lh-inc-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let next = ((this.draft.line_height + 0.05) * 20.0)
                                                .round()
                                                / 20.0;
                                            this.draft.line_height = next.clamp(1.0, 1.8);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+"),
                            )
                            .children(lh_preset_pills),
                    ),
            )
            // Font Weight & Ligatures
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Font Weight"),
                    )
                    .child(div().flex().gap(px(6.0)).children(weight_pills))
                    .child(
                        div()
                            .id("settings-ligatures-toggle")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .pt(px(2.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.font_ligatures = !this.draft.font_ligatures;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .border_1()
                                    .border_color(if ligatures {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .bg(if ligatures {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .text_color(theme.accent_fg)
                                    .when(ligatures, |el| el.child("✓")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Enable font ligatures (calt)"),
                            ),
                    ),
            )
            // Cursor Style
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Cursor Style"),
                    )
                    .child(div().flex().gap(px(8.0)).children(cursor_pills)),
            )
            // Scrollback History
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Scrollback History (lines per pane)"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Lower values save RAM with many split panes"),
                            ),
                    )
                    .child(div().flex().gap(px(8.0)).children(scrollback_pills)),
            )
            // Restore open tabs, split layouts, and working directories on startup
            .child({
                let restore_session = self.draft.restore_session_on_startup;
                div()
                    .id("settings-restore-session-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.restore_session_on_startup =
                                !this.draft.restore_session_on_startup;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Restore windows, tabs, and split layouts on startup"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Reopen local tabs, custom names, split panes, and directories (window size, position, and monitor are always saved)"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if restore_session {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if restore_session {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if restore_session { "On" } else { "Off" }),
                    )
            })
            // Open new tabs & split panes in the active terminal's working directory
            .child({
                let inherit_cwd = self.draft.open_new_tab_in_cwd;
                div()
                    .id("settings-open-in-cwd-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.open_new_tab_in_cwd = !this.draft.open_new_tab_in_cwd;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Open new tabs in current directory"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Inherit the active terminal's working directory for new tabs and splits"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if inherit_cwd {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if inherit_cwd {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if inherit_cwd { "On" } else { "Off" }),
                    )
            })
            // Highlight inactive tabs when new output or finished commands arrive
            .child({
                let highlight_activity = self.draft.highlight_tab_activity;
                div()
                    .id("settings-tab-activity-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.highlight_tab_activity =
                                !this.draft.highlight_tab_activity;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Highlight background tab activity"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Show a badge when inactive tabs receive new output or finish a command"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if highlight_activity {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if highlight_activity {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if highlight_activity { "On" } else { "Off" }),
                    )
            })
            // Confirm before closing active sessions (Off / Smart / Always)
            .child({
                let quit_modes = [
                    ("off", "Off", false, false),
                    ("smart", "Active & SSH", true, false),
                    ("always", "Always", true, true),
                ];
                let mut pills = Vec::new();
                for (idx, (_id, label, enabled, always)) in quit_modes.into_iter().enumerate() {
                    let selected = self.draft.confirm_before_quit == enabled
                        && (!enabled || self.draft.confirm_quit_always == always);
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-confirm-quit", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.confirm_before_quit = enabled;
                                    this.draft.confirm_quit_always = always;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Confirm before quitting"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Smart mode skips prompts for idle local shells while protecting running commands and SSH"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Option / Alt key behavior (Smart / Always Meta / OS Characters)
            .child({
                let alt_modes = [
                    ("smart", "Smart"),
                    ("always", "Always Meta"),
                    ("never", "OS Chars"),
                ];
                let mut pills = Vec::new();
                for (idx, (id, label)) in alt_modes.into_iter().enumerate() {
                    let selected = self.draft.option_as_alt == id;
                    let id_str = id.to_string();
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-option-as-alt", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.option_as_alt = id_str.clone();
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Option / Alt key behavior"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Smart keeps international symbols (@, {, }, |, ~) while sending Meta for other keys"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Copy on Select
            .child({
                let copy_on_select = self.draft.copy_on_select;
                div()
                    .id("settings-copy-on-select-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.copy_on_select = !this.draft.copy_on_select;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Copy selection to clipboard automatically"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Copy highlighted terminal text as soon as you release the mouse button"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if copy_on_select {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if copy_on_select {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if copy_on_select { "On" } else { "Off" }),
                    )
            })
            // Confirm before pasting multiline text / control chars
            .child({
                let confirm_paste = self.draft.confirm_multiline_paste;
                div()
                    .id("settings-confirm-paste-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.confirm_multiline_paste =
                                !this.draft.confirm_multiline_paste;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Warn on multiline paste"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Show a preview before pasting newlines or control chars (pastejacking protection)"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if confirm_paste {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if confirm_paste {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if confirm_paste { "On" } else { "Off" }),
                    )
            })
            // macOS Secure Keyboard Entry
            .when(cfg!(target_os = "macos"), |el| {
                let secure_kb = self.draft.secure_keyboard_entry;
                el.child(
                    div()
                        .id("settings-secure-kb-toggle")
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(px(6.0))
                        .bg(theme.chrome_bg)
                        .border_1()
                        .border_color(theme.chrome_border)
                        .cursor_pointer()
                        .hover(|h| h.border_color(theme.accent))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.draft.secure_keyboard_entry =
                                    !this.draft.secure_keyboard_entry;
                                this.mark_dirty(cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .child("Secure Keyboard Entry (macOS)"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child("Block other non-root apps from observing keystrokes while Fjord is focused"),
                                ),
                        )
                        .child(
                            div()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(if secure_kb {
                                    theme.accent
                                } else {
                                    theme.tab_hover_bg
                                })
                                .text_size(px(11.0))
                                .text_color(if secure_kb {
                                    theme.accent_fg
                                } else {
                                    theme.text_secondary
                                })
                                .child(if secure_kb { "On" } else { "Off" }),
                        ),
                )
            })
            .into_any_element()
    }

    fn render_vault(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let sync_input = self.render_text_input(
            "settings-sync-input",
            &self.sync_path_buf,
            "~/Dropbox/Fjord",
            ActiveField::SyncFolder,
            cx,
        );
        let remember = self.draft.remember_in_keychain;

        let target_dir = expand_user_path(&self.sync_path_buf.text());
        let target_non_empty = !target_dir.as_os_str().is_empty();
        let folder_changed = target_non_empty && target_dir != self.initial_vault_dir;
        let target_vault_exists = target_non_empty && VaultStore::open(&target_dir).exists();
        let show_unlock_prompt = folder_changed || (!self.vault_unlocked && target_vault_exists);
        let can_bio = !folder_changed && !self.vault_unlocked && self.sidebar.read(cx).can_biometric_unlock();
        let bio_verifying = self.sidebar.read(cx).biometric_verifying();
        let bio_name = crate::security::biometric_unlock_label();
        let pass_focused = self.active_field == ActiveField::VaultPassphrase;
        let pass_weak = cx.entity().downgrade();
        let pass_input = render_text_field(
            "settings-vault-passphrase",
            &self.vault_passphrase_buf,
            if target_vault_exists {
                "Enter master passphrase to unlock…"
            } else {
                "Choose a master passphrase (min 8 chars)…"
            },
            pass_focused,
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
                masked: true,
            },
            move |window, cx| {
                if let Some(entity) = pass_weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.active_field = ActiveField::VaultPassphrase;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    });
                }
            },
        );
        let vault_err = self.vault_error.clone();

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(12.0))
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(7.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w(px(7.0))
                            .h(px(7.0))
                            .rounded_full()
                            .bg(if self.vault_unlocked && !folder_changed {
                                theme.status_active
                            } else {
                                rgb(0xe5c07b).into()
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child(if folder_changed && target_vault_exists {
                                "Existing encrypted vault found in selected folder — unlock below to switch"
                            } else if folder_changed {
                                "New sync folder selected — create a vault below or click Save"
                            } else if self.vault_unlocked {
                                "Encrypted Vault Unlocked (Argon2id + XChaCha20-Poly1305)"
                            } else if target_vault_exists {
                                "Existing encrypted vault is locked — enter your master passphrase below"
                            } else {
                                "Vault is currently locked or not configured"
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Sync Folder Path"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(
                                "Point this to a Dropbox, iCloud Drive, OneDrive, Syncthing, or Git folder to sync encrypted objects across macOS and Windows.",
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .w_full()
                            .child(div().flex_1().min_w_0().child(sync_input))
                            .child(
                                div()
                                    .id("settings-browse-sync-btn")
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(32.0))
                                    .px(px(11.0))
                                    .rounded(px(6.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.browse_sync_folder(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Browse…"),
                            ),
                    ),
            )
            .when(show_unlock_prompt, |col| {
                let heading = if target_vault_exists {
                    if folder_changed {
                        "Unlock Existing Vault & Switch Folder"
                    } else {
                        "Unlock Encrypted Vault"
                    }
                } else {
                    "Create Encrypted Vault in Selected Folder"
                };
                let subtitle = if target_vault_exists {
                    "An encrypted Fjord vault was detected in this folder. Enter its master passphrase to unlock your saved hosts and groups right away."
                } else {
                    "No vault files exist in this folder yet. Set a master passphrase to initialize a new encrypted vault here."
                };
                let action_label = if target_vault_exists {
                    if folder_changed {
                        "Unlock & Use Folder"
                    } else {
                        "Unlock"
                    }
                } else {
                    "Create Vault"
                };

                col.child(
                    div()
                        .p(px(12.0))
                        .rounded(px(8.0))
                        .bg(theme.chrome_bg)
                        .border_1()
                        .border_color(if target_vault_exists {
                            theme.accent
                        } else {
                            theme.chrome_border
                        })
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(theme.text_primary)
                                        .child(heading),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child(subtitle),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .w_full()
                                .child(div().flex_1().min_w_0().child(pass_input))
                                .child(
                                    div()
                                        .id("settings-vault-unlock-btn")
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .h(px(32.0))
                                        .px(px(12.0))
                                        .rounded(px(6.0))
                                        .bg(theme.accent)
                                        .text_size(px(12.0))
                                        .text_color(theme.accent_fg)
                                        .cursor_pointer()
                                        .hover(|h| h.opacity(0.9))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_vault_unlock(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(action_label),
                                ),
                        )
                        .when(can_bio, |card| {
                            card.child(
                                div()
                                    .id("settings-vault-bio-unlock-btn")
                                    .h(px(30.0))
                                    .px(px(12.0))
                                    .rounded(px(6.0))
                                    .bg(theme.pill_tab_active_bg())
                                    .border_1()
                                    .border_color(theme.pill_tab_active_border())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.sidebar.update(cx, |sb, cx| {
                                            sb.start_biometric_unlock(cx);
                                        });
                                        cx.stop_propagation();
                                    }))
                                    .child(if bio_verifying {
                                        format!("Verifying {bio_name}…")
                                    } else {
                                        format!("Unlock with {bio_name}")
                                    }),
                            )
                        })
                        .when_some(vault_err, |card, err| {
                            card.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(if theme.is_ui_dark() {
                                        rgb(0xf87171)
                                    } else {
                                        rgb(0xc62828)
                                    })
                                    .child(err),
                            )
                        }),
                )
            })
            .child(
                div()
                    .id("settings-remember-keychain")
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.remember_in_keychain = !this.draft.remember_in_keychain;
                            if !this.draft.remember_in_keychain {
                                this.draft.require_biometric_unlock = false;
                            }
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .w(px(14.0))
                            .h(px(14.0))
                            .rounded(px(3.5))
                            .border_1()
                            .border_color(if remember {
                                theme.accent
                            } else {
                                theme.tab_border
                            })
                            .bg(if remember {
                                theme.accent
                            } else {
                                theme.chrome_bg
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .text_color(theme.accent_fg)
                            .when(remember, |el| el.child("✓")),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child(if cfg!(target_os = "macos") {
                                "Remember unlock key in macOS Keychain"
                            } else if cfg!(target_os = "windows") {
                                "Remember unlock key in Windows Credential Manager"
                            } else {
                                "Remember unlock key in OS Keyring"
                            }),
                    ),
            )
            .when(cfg!(any(target_os = "macos", target_os = "windows")), |el| {
                let bio_on = self.draft.require_biometric_unlock;
                let bio_name = crate::security::biometric_unlock_label();
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id("settings-biometric-unlock")
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.require_biometric_unlock =
                                            !this.draft.require_biometric_unlock;
                                        if this.draft.require_biometric_unlock {
                                            this.draft.remember_in_keychain = true;
                                        }
                                        this.mark_dirty(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(
                                    div()
                                        .w(px(14.0))
                                        .h(px(14.0))
                                        .rounded(px(3.5))
                                        .border_1()
                                        .border_color(if bio_on {
                                            theme.accent
                                        } else {
                                            theme.tab_border
                                        })
                                        .bg(if bio_on {
                                            theme.accent
                                        } else {
                                            theme.chrome_bg
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.0))
                                        .text_color(theme.accent_fg)
                                        .when(bio_on, |el| el.child("✓")),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .child(format!("Require {bio_name} to unlock vault")),
                                ),
                        )
                        .child(
                            div()
                                .pl(px(22.0))
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(format!(
                                    "Prompt for {bio_name} before reading the saved key on launch or after locking the vault."
                                )),
                        ),
                )
            })
            // Auto-lock vault after inactivity
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Auto-Lock Vault After Inactivity"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child("Locks the vault when idle and on app restart, wiping the vault key from RAM and clearing pooled SSH sessions."),
                    )
                    .child({
                        let current = self.draft.vault_auto_lock_mins;
                        let presets: &[(u16, &str)] = &[
                            (0, "Off"),
                            (5, "5 min"),
                            (15, "15 min"),
                            (30, "30 min"),
                            (60, "60 min"),
                        ];
                        let mut row = div().flex().flex_row().flex_wrap().gap(px(6.0));
                        for &(mins, label) in presets {
                            let active = current == mins;
                            row = row.child(
                                div()
                                    .id(SharedString::from(format!("vault-autolock-{mins}")))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.tab_active_bg
                                    } else {
                                        theme.badge_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.chrome_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if active {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.vault_auto_lock_mins = mins;
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(label),
                            );
                        }
                        row
                    }),
            )
            // Synced Devices & 3-layer Vault Backup (global + per-OS + per-device sessions)
            .when(self.vault_unlocked, |col| {
                let devices = self.sidebar.read(cx).snapshot().devices.clone();
                let this_device_id = self.draft.device_id;
                let this_os = current_os_id();
                let os_label = |os: &str| match os {
                    "macos" => "macOS",
                    "windows" => "Windows",
                    _ => "Linux",
                };
                let fmt_updated = |ms: u64| -> String {
                    if ms == 0 {
                        return "Pending sync".to_string();
                    }
                    let (y, m, d, h, min) = native_menu::local_calendar_parts(ms / 1000);
                    const MONS: [&str; 12] = [
                        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                        "Nov", "Dec",
                    ];
                    let mon = MONS.get(m.saturating_sub(1) as usize).copied().unwrap_or("Jan");
                    format!("{d} {mon} {y:04} at {h:02}:{min:02}")
                };

                let mut device_rows = div().flex().flex_col().gap(px(6.0));
                if devices.is_empty() {
                    device_rows = device_rows.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("This machine will be backed up automatically when tabs or settings change."),
                    );
                } else {
                    for (idx, dev) in devices.into_iter().enumerate() {
                        let is_self = dev.id == this_device_id;
                        let same_os = dev.os == this_os;
                        let dev_id = dev.id;
                        let session_summary = dev
                            .window_state_json
                            .as_deref()
                            .and_then(summarize_saved_app_state_json)
                            .map(|(w, t)| {
                                format!(
                                    "{w} {} · {t} {}",
                                    if w == 1 { "window" } else { "windows" },
                                    if t == 1 { "tab" } else { "tabs" }
                                )
                            })
                            .unwrap_or_else(|| "No saved session yet".to_string());
                        let can_restore = !is_self && same_os && dev.window_state_json.is_some();

                        device_rows = device_rows.child(
                            div()
                                .id(("vault-device-row", idx))
                                .px(px(10.0))
                                .py(px(8.0))
                                .rounded(px(6.0))
                                .bg(theme.modal_card_bg())
                                .border_1()
                                .border_color(if is_self {
                                    theme.accent.opacity(0.45)
                                } else {
                                    theme.modal_border()
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(theme.text_primary)
                                                        .child(dev.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(5.0))
                                                        .py(px(1.0))
                                                        .rounded(px(4.0))
                                                        .bg(theme.tab_hover_bg)
                                                        .text_size(px(10.0))
                                                        .text_color(theme.text_secondary)
                                                        .child(os_label(&dev.os)),
                                                )
                                                .when(is_self, |row| {
                                                    row.child(
                                                        div()
                                                            .px(px(5.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(theme.accent.opacity(0.18))
                                                            .text_size(px(10.0))
                                                            .text_color(theme.accent)
                                                            .child("This Device"),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!(
                                                    "{session_summary} · Updated {}",
                                                    fmt_updated(dev.updated_at)
                                                )),
                                        ),
                                )
                                .when(!is_self, |row| {
                                    row.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .when(can_restore, |btns| {
                                                btns.child(
                                                    div()
                                                        .id(("vault-dev-restore", idx))
                                                        .px(px(9.0))
                                                        .py(px(4.0))
                                                        .rounded(px(5.0))
                                                        .bg(theme.accent)
                                                        .text_size(px(11.0))
                                                        .text_color(theme.accent_fg)
                                                        .cursor_pointer()
                                                        .hover(|h| h.opacity(0.9))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.status_note = Some(
                                                                    "Restoring saved tabs from device backup…"
                                                                        .to_string(),
                                                                );
                                                                cx.emit(
                                                                    SettingsEvent::RestoreDeviceSession(
                                                                        dev_id,
                                                                    ),
                                                                );
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Restore Tabs"),
                                                )
                                            })
                                            .when(!same_os, |btns| {
                                                btns.child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(theme.text_muted)
                                                        .child("Different OS"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .id(("vault-dev-remove", idx))
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.tab_hover_bg)
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |_, _, _, cx| {
                                                            cx.emit(
                                                                SettingsEvent::DeleteDeviceBackup(
                                                                    dev_id,
                                                                ),
                                                            );
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Remove"),
                                            ),
                                    )
                                }),
                        );
                    }
                }

                col.child(
                    div()
                        .pt(px(10.0))
                        .border_t_1()
                        .border_color(theme.chrome_border)
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("Synced Devices & OS Profiles"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child(format!(
                                            "Global settings (settings.fjord) and {} preferences (os/{this_os}.fjord) sync automatically. Each computer backs up its own window & tab layout under devices/.",
                                            os_label(this_os)
                                        )),
                                ),
                        )
                        .child(device_rows),
                )
            })
            .child(
                div()
                    .pt(px(10.0))
                    .border_t_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("settings-import-ssh-btn")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(theme.tab_border)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.status_note =
                                        Some("Imported hosts from ~/.ssh/config".to_string());
                                    cx.emit(SettingsEvent::ImportSshConfig);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Import ~/.ssh/config"),
                    )
                    .child(
                        div()
                            .id("settings-rerun-setup-btn")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(theme.tab_border)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_, _, _, cx| {
                                    cx.emit(SettingsEvent::OpenSetupScreen);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Open Welcome & Vault Setup"),
                    ),
            )
            .into_any_element()
    }

    fn render_ssh(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let user_input = self.render_text_input(
            "settings-ssh-user-input",
            &self.default_user_buf,
            "Leave empty to use current OS username",
            ActiveField::DefaultSshUser,
            cx,
        );
        let strict = self.draft.host_key_policy == "strict";

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(12.0))
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(7.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(if self.agent_status.available {
                                        theme.status_active
                                    } else {
                                        rgb(0xe5c07b).into()
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child(self.agent_status.label.clone()),
                            ),
                    )
                    .when_some(self.agent_status.detail.clone(), |el, detail| {
                        el.child(
                            div()
                                .pl(px(15.0))
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(detail),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Default SSH Username"),
                    )
                    .child(user_input),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Host Key Verification Policy (~/.ssh/known_hosts)"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("hk-tofu-btn")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(if !strict {
                                        theme.button_hover_bg
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if !strict {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if !strict {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.host_key_policy = "tofu".to_string();
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Prompt & Save (Interactive TOFU)"),
                            )
                            .child(
                                div()
                                    .id("hk-strict-btn")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(if strict {
                                        theme.button_hover_bg
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if strict {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if strict {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.host_key_policy = "strict".to_string();
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Strict (Known Hosts Only)"),
                            ),
                    ),
            )
            // SSH Keepalive interval
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child("SSH Keepalive Interval"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("Sends periodic SSH keepalive probes to prevent idle VPN/NAT disconnects."),
                    )
                    .child({
                        let current = self.draft.ssh_keepalive_secs;
                        let presets: &[(u16, &str)] = &[
                            (0, "Off"),
                            (15, "15s"),
                            (30, "30s"),
                            (60, "60s"),
                            (120, "120s"),
                        ];
                        let mut row = div().flex().flex_row().flex_wrap().gap(px(6.0));
                        for &(secs, label) in presets {
                            let active = current == secs;
                            row = row.child(
                                div()
                                    .id(SharedString::from(format!("ssh-keepalive-{secs}")))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.tab_active_bg
                                    } else {
                                        theme.badge_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.chrome_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if active {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.ssh_keepalive_secs = secs;
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(label),
                            );
                        }
                        row
                    }),
            )
            .into_any_element()
    }

    fn render_keybindings(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let has_overrides = !self.draft.keybindings.is_empty();
        let recording = self.recording_keybinding;

        let mut container = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(theme.text_primary)
                                    .child("Keyboard Shortcuts"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Click Record, press a key combo with Cmd/Ctrl/Option, then click Save."),
                            ),
                    )
                    .when(has_overrides, |el| {
                        el.child(
                            div()
                                .id("kb-reset-all")
                                .px(px(9.0))
                                .py(px(4.0))
                                .rounded(px(5.0))
                                .bg(theme.badge_bg)
                                .border_1()
                                .border_color(theme.chrome_border)
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.keybindings.clear();
                                        this.recording_keybinding = None;
                                        this.mark_dirty(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Reset All"),
                        )
                    }),
            );

        let categories = ["Window & Tabs", "Panes", "SSH & Tools", "Terminal"];
        for cat in categories {
            let mut section = div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .pt(px(4.0))
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(cat),
                );

            for spec in KEYBINDING_SPECS.iter().filter(|s| s.category == cat) {
                let spec_id = spec.id;
                let is_recording = recording == Some(spec_id);
                let is_custom = self.draft.keybindings.contains_key(spec_id);
                let effective = spec.effective_key(&self.draft.keybindings);
                let display = if is_recording {
                    "Press shortcut… (Esc to cancel)".to_string()
                } else {
                    display_keystroke(effective)
                };

                section = section.child(
                    div()
                        .id(SharedString::from(format!("kb-row-{spec_id}")))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(if is_recording {
                            theme.tab_active_bg
                        } else {
                            theme.modal_card_bg()
                        })
                        .border_1()
                        .border_color(if is_recording {
                            theme.accent
                        } else {
                            theme.chrome_border
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .child(spec.label),
                                )
                                .when(is_custom, |el| {
                                    el.child(
                                        div()
                                            .px(px(5.0))
                                            .py(px(1.0))
                                            .rounded(px(3.0))
                                            .bg(theme.badge_bg)
                                            .text_size(px(9.5))
                                            .text_color(theme.accent)
                                            .child("Custom"),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id(SharedString::from(format!("kb-record-{spec_id}")))
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(5.0))
                                        .bg(if is_recording {
                                            theme.accent
                                        } else {
                                            theme.badge_bg
                                        })
                                        .border_1()
                                        .border_color(if is_recording {
                                            theme.accent
                                        } else {
                                            theme.chrome_border
                                        })
                                        .text_size(px(11.0))
                                        .text_color(if is_recording {
                                            theme.accent_fg
                                        } else {
                                            theme.text_primary
                                        })
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, window, cx| {
                                                this.active_field = ActiveField::None;
                                                if this.recording_keybinding == Some(spec_id) {
                                                    this.recording_keybinding = None;
                                                } else {
                                                    this.recording_keybinding = Some(spec_id);
                                                }
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(display),
                                )
                                .when(is_custom && !is_recording, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("kb-reset-{spec_id}")))
                                            .px(px(6.0))
                                            .py(px(3.0))
                                            .rounded(px(4.0))
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.draft.keybindings.remove(spec_id);
                                                    this.mark_dirty(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Reset"),
                                    )
                                }),
                        ),
                );
            }

            container = container.child(section);
        }

        container.into_any_element()
    }
    fn render_sftp(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_readable = self.draft.sftp_date_format != "iso";
        let folders_first = self.draft.sftp_folders_first;
        let col_size = self.draft.sftp_col_size;
        let col_date = self.draft.sftp_col_date;
        let col_kind = self.draft.sftp_col_kind;
        let col_perms = self.draft.sftp_col_permissions;

        let date_card = |id: &'static str,
                         title: &'static str,
                         example: &'static str,
                         active: bool,
                         fmt_val: &'static str| {
            div()
                .id(id)
                .flex_1()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(if active {
                    theme.tab_active_bg
                } else {
                    theme.modal_card_bg()
                })
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .cursor_pointer()
                .hover(|h| h.bg(theme.button_hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.draft.sftp_date_format = fmt_val.to_string();
                        this.dirty = true;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if active {
                            theme.accent
                        } else {
                            theme.text_primary
                        })
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(example),
                )
        };

        let col_chip = |id: &'static str, label: &'static str, active: bool| {
            div()
                .id(id)
                .px(px(12.0))
                .h(px(30.0))
                .rounded(px(6.0))
                .bg(if active {
                    theme.accent
                } else {
                    theme.tab_hover_bg
                })
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(12.0))
                .text_color(if active {
                    theme.accent_fg
                } else {
                    theme.text_secondary
                })
                .cursor_pointer()
                .hover(|h| {
                    if active {
                        h.opacity(0.92)
                    } else {
                        h.bg(theme.button_hover_bg)
                            .text_color(theme.text_primary)
                    }
                })
                .child(if active { format!("✓ {label}") } else { label.to_string() })
        };

        div()
            .flex()
            .flex_col()
            .gap(px(20.0))
            // Date & time format
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.text_primary)
                            .child("Date & Time Format"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("Displayed in your local timezone, left-aligned in the Date column."),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(date_card(
                                "sftp-date-readable",
                                "Readable",
                                "21 Dec 2026 at 14:01",
                                is_readable,
                                "readable",
                            ))
                            .child(date_card(
                                "sftp-date-iso",
                                "ISO 8601",
                                "2026-12-21 14:01",
                                !is_readable,
                                "iso",
                            )),
                    ),
            )
            // Sorting
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Keep Folders on Top"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child(if folders_first {
                                        "Folders are grouped above regular files when sorting."
                                    } else {
                                        "Folders and files are sorted together in a single unified list."
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-toggle-folders-first")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(if folders_first {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .border_1()
                            .border_color(if folders_first {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .text_color(if folders_first {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_folders_first = !this.draft.sftp_folders_first;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if folders_first { "On" } else { "Off" }),
                    ),
            )
            // Visible columns
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Visible Columns"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Name is always shown. You can also right-click any SFTP column header to toggle columns."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(col_chip("sftp-col-size", "Size", col_size).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_size = !this.draft.sftp_col_size;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(col_chip("sftp-col-date", "Date", col_date).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_date = !this.draft.sftp_col_date;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(col_chip("sftp-col-kind", "Kind", col_kind).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_kind = !this.draft.sftp_col_kind;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(
                                col_chip("sftp-col-perms", "Permissions", col_perms).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.sftp_col_permissions =
                                            !this.draft.sftp_col_permissions;
                                        this.dirty = true;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_updates(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let selected_channel = UpdateChannel::from_name(&self.draft.update_channel);
        let version_label = current_version_label();
        let install_mode = if can_self_install_for_channel(selected_channel) {
            "In-app updates enabled (Ed25519 signature + SHA-256 verified)"
        } else {
            "Manual installer mode (opens signed release page)"
        };

        let channel_card = |id: &'static str,
                            channel: UpdateChannel,
                            title: &'static str,
                            desc: &'static str| {
            let active = selected_channel == channel;
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(theme.modal_card_bg())
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .cursor_pointer()
                .hover(|h| h.border_color(theme.accent))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.draft.update_channel = channel.as_str().to_string();
                        this.mark_dirty(cx);
                        cx.emit(SettingsEvent::CheckUpdates(channel));
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_primary
                                })
                                .child(title),
                        )
                        .when(active, |row| {
                            row.child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(theme.accent),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(desc),
                )
        };

        let status_card: AnyElement = match &self.update_state {
            UpdateState::Idle => div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.text_secondary)
                        .child("Check GitHub Releases for a newer Stable or Nightly build."),
                )
                .child(
                    div()
                        .id("updates-check-btn")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(theme.accent)
                        .text_size(px(12.0))
                        .text_color(theme.accent_fg)
                        .cursor_pointer()
                        .hover(|h| h.opacity(0.9))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Check for Updates"),
                )
                .into_any_element(),
            UpdateState::Checking => div()
                .text_size(px(12.0))
                .text_color(theme.text_secondary)
                .child(format!(
                    "Checking GitHub Releases ({} channel)…",
                    selected_channel.label()
                ))
                .into_any_element(),
            UpdateState::UpToDate { checked_channel } => div()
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
                                .w(px(7.0))
                                .h(px(7.0))
                                .rounded_full()
                                .bg(theme.status_active),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(theme.text_primary)
                                .child(format!(
                                    "You are up to date on the {} channel.",
                                    checked_channel.label()
                                )),
                        ),
                )
                .child(
                    div()
                        .id("updates-recheck-btn")
                        .px(px(11.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(theme.tab_active_bg)
                        .border_1()
                        .border_color(theme.modal_border())
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .cursor_pointer()
                        .hover(|h| {
                            h.bg(theme.button_hover_bg)
                                .text_color(theme.text_primary)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Check Again"),
                )
                .into_any_element(),
            UpdateState::Available { release, .. } => {
                let rel_ver = release.display_version();
                let rel_url = release.html_url.clone();
                let can_install = can_self_install_release(release);
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.accent)
                                            .child(format!("Update available: {rel_ver}")),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(format!(
                                                "Tag {} · Ed25519 + SHA-256 verified",
                                                release.tag_name
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("updates-open-release-btn")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(theme.tab_active_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    open_release_url(&rel_url, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Release Notes"),
                                    )
                                    .child(
                                        div()
                                            .id("updates-install-btn")
                                            .px(px(12.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(theme.accent)
                                            .text_size(px(12.0))
                                            .text_color(theme.accent_fg)
                                            .cursor_pointer()
                                            .hover(|h| h.opacity(0.9))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    cx.emit(SettingsEvent::InstallUpdate(
                                                        selected_channel,
                                                    ));
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(if can_install {
                                                "Install & Restart"
                                            } else {
                                                "Download Installer"
                                            }),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
            UpdateState::Downloading { release, progress } => {
                let pct = (*progress * 100.0).clamp(0.0, 100.0);
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(12.0))
                            .child(
                                div()
                                    .text_color(theme.text_primary)
                                    .child(format!(
                                        "Downloading {} & verifying SHA-256…",
                                        release.display_version()
                                    )),
                            )
                            .child(
                                div()
                                    .text_color(theme.accent)
                                    .child(format!("{pct:.0}%")),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(6.0))
                            .rounded(px(3.0))
                            .bg(theme.chrome_bg)
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(pct / 100.0))
                                    .bg(theme.accent),
                            ),
                    )
                    .into_any_element()
            }
            UpdateState::ReadyToRestart(release) => div()
                .text_size(px(12.0))
                .text_color(theme.status_active)
                .child(format!(
                    "Installed {} — restarting Fjord…",
                    release.display_version()
                ))
                .into_any_element(),
            UpdateState::Failed(err) => div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(11.5))
                        .text_color(if theme.is_ui_dark() {
                            rgb(0xf87171)
                        } else {
                            rgb(0xc62828)
                        })
                        .child(err.clone()),
                )
                .child(
                    div()
                        .id("updates-retry-btn")
                        .flex_none()
                        .px(px(11.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(theme.tab_active_bg)
                        .border_1()
                        .border_color(theme.modal_border())
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .cursor_pointer()
                        .hover(|h| {
                            h.bg(theme.button_hover_bg)
                                .text_color(theme.text_primary)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Retry"),
                )
                .into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .text_color(theme.text_primary)
                            .child("Updates & Release Channel"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("Choose between Stable tagged releases and Nightly builds from main. You can switch between channels at any time."),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("INSTALLED VERSION"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .child(format!("Fjord {version_label}")),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(install_mode),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child("Release Channel"),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .gap(px(10.0))
                            .child(channel_card(
                                "channel-stable",
                                UpdateChannel::Stable,
                                "Stable",
                                "Tested semantic releases (vX.Y.Z). Recommended for daily reliability.",
                            ))
                            .child(channel_card(
                                "channel-nightly",
                                UpdateChannel::Nightly,
                                "Nightly",
                                "Latest green build from main. Switch back to Stable whenever you like.",
                            )),
                    ),
            )
            .child(
                div()
                    .id("updates-auto-check-toggle")
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.auto_check_updates = !this.draft.auto_check_updates;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Automatically check for updates on startup"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("Checks GitHub Releases in the background without installing anything automatically."),
                            ),
                    )
                    .child(
                        div()
                            .px(px(10.0))
                            .py(px(3.0))
                            .rounded(px(12.0))
                            .bg(if self.draft.auto_check_updates {
                                theme.accent
                            } else {
                                theme.chrome_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if self.draft.auto_check_updates {
                                theme.accent_fg
                            } else {
                                theme.text_muted
                            })
                            .child(if self.draft.auto_check_updates {
                                "On"
                            } else {
                                "Off"
                            }),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .child(status_card),
            )
            .into_any_element()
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
        let nav_updates = self.render_nav_item("Updates", SettingsSection::Updates, cx);

        let body = match self.section {
            SettingsSection::Appearance => self.render_appearance(cx),
            SettingsSection::Terminal => self.render_terminal(cx),
            SettingsSection::Keybindings => self.render_keybindings(cx),
            SettingsSection::Vault => self.render_vault(cx),
            SettingsSection::Ssh => self.render_ssh(cx),
            SettingsSection::Sftp => self.render_sftp(cx),
            SettingsSection::Updates => self.render_updates(cx),
        };

        let section_title = match self.section {
            SettingsSection::Appearance => "Appearance",
            SettingsSection::Terminal => "Terminal",
            SettingsSection::Keybindings => "Keybindings",
            SettingsSection::Vault => "Vault & Sync",
            SettingsSection::Ssh => "SSH & Agent",
            SettingsSection::Sftp => "SFTP",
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
