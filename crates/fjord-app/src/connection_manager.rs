//! Dedicated Connection Manager modal: organize, search, create, edit, and launch saved SSH hosts.

use std::collections::HashMap;

use fjord_ssh::agent::{AgentKeyInfo, list_agent_keys_blocking};
use fjord_ssh::ssh::{sanitize_terminal_text, validate_ssh_host, validate_ssh_username};
use fjord_vault::{HostGroup, HostProfile};
use gpui::{
    AnyElement, App, Context, Entity, EventEmitter, FocusHandle, Focusable, Hsla, KeyDownEvent,
    MouseButton, Pixels, Point, SharedString, Subscription, Task, Window, deferred, div,
    prelude::*, px, rgb, rgba,
};
use uuid::Uuid;

use crate::native_menu::{self, NativeMenuItem};
use crate::sidebar::VaultSidebar;
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{HOST_COLOR_PRESETS, Theme, host_color_hex};

/// Events emitted by `ConnectionManagerModal` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum ConnectionManagerEvent {
    Connect(HostProfile),
    SplitRight(HostProfile),
    OpenSftp(HostProfile),
    Close,
}

#[derive(Debug, Clone)]
enum GroupDialog {
    Create,
    Rename(HostGroup),
}

#[derive(Debug, Clone)]
enum ContextMenuTarget {
    Host(HostProfile),
    Group(HostGroup),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupFilter {
    All,
    Ungrouped,
    Group(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManagerView {
    List,
    Editor { editing_id: Option<Uuid> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorDropdown {
    Group,
    SshKey,
    JumpHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    Search,
    VaultPassphrase,
    NewGroup,
    EditName,
    EditHostname,
    EditPort,
    EditUsername,
    EditTags,
    EditNotes,
}

/// Interactive Connection Manager overlay backed by Fjord's encrypted Vault.
pub struct ConnectionManagerModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    sidebar: Entity<VaultSidebar>,
    _sidebar_obs: Subscription,

    view: ManagerView,
    group_filter: GroupFilter,
    active_field: ActiveField,
    selected_idx: usize,
    confirm_delete_host: Option<Uuid>,
    confirm_delete_group: Option<Uuid>,
    group_dialog: Option<GroupDialog>,
    context_menu: Option<(ContextMenuTarget, Point<Pixels>)>,
    _menu_task: Option<Task<()>>,
    open_dropdown: Option<EditorDropdown>,

    // Unlock / create vault buffers
    passphrase_buf: TextFieldState,
    remember_in_keychain: bool,

    // List & group buffers
    search_buf: TextFieldState,
    new_group_buf: TextFieldState,

    // Connection editor buffers
    edit_name: TextFieldState,
    edit_hostname: TextFieldState,
    edit_port: TextFieldState,
    edit_username: TextFieldState,
    edit_group_id: Option<Uuid>,
    edit_color: Option<String>,
    edit_jump_host_id: Option<Uuid>,
    edit_ssh_key_fp: Option<String>,
    edit_ssh_key_label: Option<String>,
    edit_forward_agent: bool,
    edit_tags: Vec<String>,
    edit_tag_input: TextFieldState,
    edit_notes: TextFieldState,

    agent_keys: Vec<AgentKeyInfo>,
    agent_keys_loading: bool,
    agent_keys_error: Option<String>,
    _agent_keys_task: Option<Task<()>>,

    status: Option<String>,
    error: Option<String>,
}

impl EventEmitter<ConnectionManagerEvent> for ConnectionManagerModal {}

impl Focusable for ConnectionManagerModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for ConnectionManagerModal {
    fn drop(&mut self) {
        self.passphrase_buf.zeroize();
    }
}

impl ConnectionManagerModal {
    pub fn new(
        sidebar: Entity<VaultSidebar>,
        theme: Theme,
        ui_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let unlocked = sidebar.read(cx).is_unlocked();
        let sidebar_obs = cx.observe(&sidebar, |this, sb, cx| {
            if sb.read(cx).is_unlocked() && this.active_field == ActiveField::VaultPassphrase {
                this.active_field = ActiveField::None;
                this.passphrase_buf.zeroize();
                this.error = None;
            }
            cx.notify();
        });

        let mut modal = Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            sidebar,
            _sidebar_obs: sidebar_obs,
            view: ManagerView::List,
            group_filter: GroupFilter::All,
            active_field: if unlocked {
                ActiveField::None
            } else {
                ActiveField::VaultPassphrase
            },
            selected_idx: 0,
            confirm_delete_host: None,
            confirm_delete_group: None,
            group_dialog: None,
            context_menu: None,
            _menu_task: None,
            open_dropdown: None,
            passphrase_buf: TextFieldState::new(),
            remember_in_keychain: true,
            search_buf: TextFieldState::new(),
            new_group_buf: TextFieldState::new(),
            edit_name: TextFieldState::new(),
            edit_hostname: TextFieldState::new(),
            edit_port: TextFieldState::with_text("22"),
            edit_username: TextFieldState::new(),
            edit_group_id: None,
            edit_color: None,
            edit_jump_host_id: None,
            edit_ssh_key_fp: None,
            edit_ssh_key_label: None,
            edit_forward_agent: false,
            edit_tags: Vec::new(),
            edit_tag_input: TextFieldState::new(),
            edit_notes: TextFieldState::new(),
            agent_keys: Vec::new(),
            agent_keys_loading: false,
            agent_keys_error: None,
            _agent_keys_task: None,
            status: None,
            error: None,
        };
        modal.refresh_agent_keys(cx);
        modal
    }

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    fn refresh_agent_keys(&mut self, cx: &mut Context<Self>) {
        self.agent_keys_loading = true;
        self.agent_keys_error = None;
        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { list_agent_keys_blocking() })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.agent_keys_loading = false;
                match result {
                    Ok(keys) => {
                        this.agent_keys = keys;
                        this.agent_keys_error = None;
                    }
                    Err(err) => {
                        this.agent_keys.clear();
                        this.agent_keys_error = Some(err);
                    }
                }
                cx.notify();
            });
        });
        self._agent_keys_task = Some(task);
    }

    fn filtered_hosts(&self, cx: &App) -> Vec<HostProfile> {
        let sb = self.sidebar.read(cx);
        if !sb.is_unlocked() {
            return Vec::new();
        }
        let query = self.search_buf.text().trim().to_ascii_lowercase();
        let mut hosts: Vec<HostProfile> = sb
            .snapshot()
            .hosts
            .iter()
            .filter(|h| match self.group_filter {
                GroupFilter::All => true,
                GroupFilter::Ungrouped => h.group_id.is_none(),
                GroupFilter::Group(gid) => h.group_id == Some(gid),
            })
            .filter(|h| {
                if query.is_empty() {
                    return true;
                }
                h.name.to_ascii_lowercase().contains(&query)
                    || h.hostname.to_ascii_lowercase().contains(&query)
                    || h.username
                        .as_deref()
                        .is_some_and(|u| u.to_ascii_lowercase().contains(&query))
                    || h.notes.to_ascii_lowercase().contains(&query)
                    || h.tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&query))
            })
            .cloned()
            .collect();
        hosts.sort_by_cached_key(|h| h.name.to_ascii_lowercase());
        hosts
    }

    fn open_new_editor(&mut self, cx: &mut Context<Self>) {
        self.view = ManagerView::Editor { editing_id: None };
        self.active_field = ActiveField::EditName;
        self.open_dropdown = None;
        self.context_menu = None;
        self.confirm_delete_host = None;
        self.confirm_delete_group = None;
        self.edit_name.clear();
        self.edit_hostname.clear();
        self.edit_port.set_text("22");
        self.edit_username.clear();
        self.edit_group_id = match self.group_filter {
            GroupFilter::Group(gid) => Some(gid),
            _ => None,
        };
        self.edit_color = None;
        self.edit_jump_host_id = None;
        self.edit_ssh_key_fp = None;
        self.edit_ssh_key_label = None;
        self.edit_forward_agent = false;
        self.edit_tags.clear();
        self.edit_tag_input.clear();
        self.edit_notes.clear();
        self.error = None;
        self.status = None;
        cx.notify();
    }

    fn open_edit_editor(&mut self, host: &HostProfile, cx: &mut Context<Self>) {
        self.view = ManagerView::Editor {
            editing_id: Some(host.id),
        };
        self.active_field = ActiveField::EditName;
        self.open_dropdown = None;
        self.context_menu = None;
        self.confirm_delete_host = None;
        self.confirm_delete_group = None;
        self.edit_name.set_text(host.name.clone());
        self.edit_hostname.set_text(host.hostname.clone());
        self.edit_port.set_text(host.port.to_string());
        self.edit_username
            .set_text(host.username.clone().unwrap_or_default());
        self.edit_group_id = host.group_id;
        self.edit_color = host.color.clone();
        self.edit_jump_host_id = host.jump_host_id;
        self.edit_ssh_key_fp = host.ssh_key_fingerprint.clone();
        self.edit_ssh_key_label = host.ssh_key_label.clone();
        self.edit_forward_agent = host.forward_agent;
        self.edit_tags = host.tags.clone();
        self.edit_tag_input.clear();
        self.edit_notes.set_text(host.notes.clone());
        self.error = None;
        self.status = None;
        cx.notify();
    }

    fn commit_pending_tag(&mut self) -> bool {
        let raw = self.edit_tag_input.text();
        let cleaned = sanitize_terminal_text(raw.trim());
        self.edit_tag_input.clear();
        if cleaned.is_empty() || self.edit_tags.len() >= 12 {
            return false;
        }
        if !self
            .edit_tags
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&cleaned))
        {
            self.edit_tags.push(cleaned);
            return true;
        }
        false
    }

    fn save_editor(&mut self, and_connect: bool, cx: &mut Context<Self>) {
        let hostname = self.edit_hostname.text().trim().to_string();
        if let Err(err) = validate_ssh_host(&hostname) {
            self.error = Some(err);
            self.active_field = ActiveField::EditHostname;
            cx.notify();
            return;
        }

        let port_raw = self.edit_port.text();
        let port_str = port_raw.trim();
        let port = if port_str.is_empty() {
            22u16
        } else {
            match port_str.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    self.error = Some("Port must be a number between 1 and 65535".to_string());
                    self.active_field = ActiveField::EditPort;
                    cx.notify();
                    return;
                }
            }
        };

        let username_raw = self.edit_username.text();
        let username_trimmed = username_raw.trim();
        let username = if username_trimmed.is_empty() {
            None
        } else {
            if let Err(err) = validate_ssh_username(username_trimmed) {
                self.error = Some(err);
                self.active_field = ActiveField::EditUsername;
                cx.notify();
                return;
            }
            Some(username_trimmed.to_string())
        };

        let name_raw = self.edit_name.text();
        let name = if name_raw.trim().is_empty() {
            hostname.clone()
        } else {
            sanitize_terminal_text(name_raw.trim())
        };

        self.commit_pending_tag();
        let tags: Vec<String> = self
            .edit_tags
            .iter()
            .map(|t| sanitize_terminal_text(t.trim()))
            .filter(|t| !t.is_empty())
            .take(12)
            .collect();
        let notes = sanitize_terminal_text(self.edit_notes.text().trim());

        let editing_id = match self.view {
            ManagerView::Editor { editing_id } => editing_id,
            ManagerView::List => None,
        };

        let profile_id = editing_id.unwrap_or_else(Uuid::new_v4);
        let jump_host_id = self.edit_jump_host_id.filter(|&jid| jid != profile_id);
        let profile = HostProfile {
            id: profile_id,
            name: name.clone(),
            hostname,
            port,
            username,
            group_id: self.edit_group_id,
            tags,
            color: self.edit_color.clone(),
            jump_host_id,
            forward_agent: self.edit_forward_agent,
            ssh_key_fingerprint: self.edit_ssh_key_fp.clone(),
            ssh_key_label: self.edit_ssh_key_label.clone(),
            notes,
            updated_at: 0,
            deleted: false,
        };

        let res = self
            .sidebar
            .update(cx, |sb, cx| sb.save_host(profile.clone(), cx));
        match res {
            Ok(()) => {
                self.error = None;
                self.view = ManagerView::List;
                self.active_field = ActiveField::None;
                self.status = Some(if editing_id.is_some() {
                    format!("Updated connection `{name}`")
                } else {
                    format!("Saved connection `{name}`")
                });
                if and_connect {
                    cx.emit(ConnectionManagerEvent::Connect(profile));
                }
                cx.notify();
            }
            Err(err) => {
                self.error = Some(err);
                cx.notify();
            }
        }
    }

    fn submit_vault_passphrase(&mut self, cx: &mut Context<Self>) {
        let passphrase = zeroize::Zeroizing::new(self.passphrase_buf.take_text());
        let remember = self.remember_in_keychain;
        let exists = self.sidebar.read(cx).vault_exists();

        let res = self.sidebar.update(cx, |sb, cx| {
            if exists {
                sb.unlock_with_passphrase(&passphrase, remember, cx)
            } else {
                sb.create_with_passphrase(&passphrase, remember, cx)
            }
        });
        drop(passphrase);

        match res {
            Ok(()) => {
                self.error = None;
                self.active_field = ActiveField::None;
                self.status = Some(if exists {
                    "Encrypted vault unlocked".to_string()
                } else {
                    "Encrypted vault created".to_string()
                });
                cx.notify();
            }
            Err(err) => {
                self.error = Some(err);
                self.active_field = ActiveField::VaultPassphrase;
                cx.notify();
            }
        }
    }

    fn submit_group_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.group_dialog.clone() else {
            return;
        };
        let name = sanitize_terminal_text(self.new_group_buf.text().trim());
        if name.is_empty() {
            self.error = Some("Enter a group name".to_string());
            cx.notify();
            return;
        }
        match dialog {
            GroupDialog::Create => {
                let group = HostGroup::new(name.clone(), None);
                let group_id = group.id;
                let res = self.sidebar.update(cx, |sb, cx| sb.save_group(group, cx));
                match res {
                    Ok(()) => {
                        self.new_group_buf.clear();
                        self.group_dialog = None;
                        if matches!(self.view, ManagerView::Editor { .. }) {
                            self.edit_group_id = Some(group_id);
                        } else {
                            self.group_filter = GroupFilter::Group(group_id);
                        }
                        self.active_field = ActiveField::None;
                        self.status = Some(format!("Created group `{name}`"));
                        self.error = None;
                        cx.notify();
                    }
                    Err(err) => {
                        self.error = Some(err);
                        cx.notify();
                    }
                }
            }
            GroupDialog::Rename(mut group) => {
                group.name = name.clone();
                let res = self.sidebar.update(cx, |sb, cx| sb.save_group(group, cx));
                match res {
                    Ok(()) => {
                        self.new_group_buf.clear();
                        self.group_dialog = None;
                        self.active_field = ActiveField::None;
                        self.status = Some(format!("Renamed group to `{name}`"));
                        self.error = None;
                        cx.notify();
                    }
                    Err(err) => {
                        self.error = Some(err);
                        cx.notify();
                    }
                }
            }
        }
    }

    fn active_field_state(&self) -> Option<(&TextFieldState, bool)> {
        match self.active_field {
            ActiveField::None => None,
            ActiveField::Search => Some((&self.search_buf, false)),
            ActiveField::VaultPassphrase => Some((&self.passphrase_buf, true)),
            ActiveField::NewGroup => Some((&self.new_group_buf, false)),
            ActiveField::EditName => Some((&self.edit_name, false)),
            ActiveField::EditHostname => Some((&self.edit_hostname, false)),
            ActiveField::EditPort => Some((&self.edit_port, false)),
            ActiveField::EditUsername => Some((&self.edit_username, false)),
            ActiveField::EditTags => Some((&self.edit_tag_input, false)),
            ActiveField::EditNotes => Some((&self.edit_notes, false)),
        }
    }

    fn cycle_editor_field(&mut self, forward: bool) {
        const ORDER: [ActiveField; 6] = [
            ActiveField::EditName,
            ActiveField::EditHostname,
            ActiveField::EditPort,
            ActiveField::EditUsername,
            ActiveField::EditTags,
            ActiveField::EditNotes,
        ];
        let idx = ORDER
            .iter()
            .position(|&f| f == self.active_field)
            .unwrap_or(0);
        let next = if forward {
            (idx + 1) % ORDER.len()
        } else if idx == 0 {
            ORDER.len() - 1
        } else {
            idx - 1
        };
        self.active_field = ORDER[next];
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;
        let unlocked = self.sidebar.read(cx).is_unlocked();

        match key {
            "escape" => {
                if self.context_menu.take().is_some() {
                    cx.notify();
                } else if self.group_dialog.is_some() {
                    self.group_dialog = None;
                    self.new_group_buf.clear();
                    self.active_field = ActiveField::None;
                    self.error = None;
                    cx.notify();
                } else if self.open_dropdown.take().is_some() {
                    cx.notify();
                } else if matches!(self.view, ManagerView::Editor { .. }) {
                    self.view = ManagerView::List;
                    self.active_field = ActiveField::None;
                    self.error = None;
                    cx.notify();
                } else if self.active_field == ActiveField::Search {
                    self.active_field = ActiveField::None;
                    cx.notify();
                } else if self.confirm_delete_host.is_some() || self.confirm_delete_group.is_some()
                {
                    self.confirm_delete_host = None;
                    self.confirm_delete_group = None;
                    cx.notify();
                } else {
                    self.passphrase_buf.zeroize();
                    cx.emit(ConnectionManagerEvent::Close);
                }
                cx.stop_propagation();
                return;
            }
            "enter" => {
                if !unlocked {
                    self.submit_vault_passphrase(cx);
                } else if self.group_dialog.is_some() && self.active_field == ActiveField::NewGroup
                {
                    self.submit_group_dialog(cx);
                } else if matches!(self.view, ManagerView::Editor { .. })
                    && self.active_field == ActiveField::EditTags
                    && !mods.platform
                    && !mods.control
                    && !self.edit_tag_input.text().trim().is_empty()
                {
                    self.commit_pending_tag();
                    self.error = None;
                    cx.notify();
                } else if matches!(self.view, ManagerView::Editor { .. }) {
                    self.save_editor(mods.platform || mods.control, cx);
                } else {
                    let hosts = self.filtered_hosts(cx);
                    if let Some(host) = hosts.get(self.selected_idx).cloned() {
                        if mods.platform || mods.control {
                            cx.emit(ConnectionManagerEvent::SplitRight(host));
                        } else {
                            cx.emit(ConnectionManagerEvent::Connect(host));
                        }
                    }
                }
                cx.stop_propagation();
                return;
            }
            "backspace"
                if unlocked
                    && matches!(self.view, ManagerView::Editor { .. })
                    && self.active_field == ActiveField::EditTags
                    && self.edit_tag_input.is_empty()
                    && !self.edit_tags.is_empty() =>
            {
                self.edit_tags.pop();
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "tab" if unlocked && matches!(self.view, ManagerView::Editor { .. }) => {
                if self.active_field == ActiveField::EditTags
                    && !self.edit_tag_input.text().trim().is_empty()
                {
                    self.commit_pending_tag();
                }
                self.cycle_editor_field(!mods.shift);
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "down"
                if unlocked
                    && matches!(self.view, ManagerView::List)
                    && self.group_dialog.is_none() =>
            {
                let len = self.filtered_hosts(cx).len();
                if len > 0 {
                    self.selected_idx = (self.selected_idx + 1) % len;
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            "up" if unlocked
                && matches!(self.view, ManagerView::List)
                && self.group_dialog.is_none() =>
            {
                let len = self.filtered_hosts(cx).len();
                if len > 0 {
                    self.selected_idx = if self.selected_idx == 0 {
                        len - 1
                    } else {
                        self.selected_idx - 1
                    };
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if mods.control && key == "u" {
            if let Some((field, _)) = self.active_field_state() {
                field.zeroize();
                if self.active_field == ActiveField::Search {
                    self.selected_idx = 0;
                }
                self.error = None;
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        // Press '/' in list view when no input is focused to jump into search.
        if unlocked
            && matches!(self.view, ManagerView::List)
            && self.active_field == ActiveField::None
            && !mods.platform
            && !mods.control
            && event.keystroke.key_char.as_deref() == Some("/")
        {
            self.active_field = ActiveField::Search;
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if let Some((field, masked)) = self.active_field_state() {
            let field = field.clone();
            let outcome = field.handle_key_down(event, masked, cx);
            if outcome.handled {
                if outcome.text_changed {
                    if self.active_field == ActiveField::EditPort {
                        let digits: String = field
                            .text()
                            .chars()
                            .filter(|c| c.is_ascii_digit())
                            .take(5)
                            .collect();
                        if digits != field.text() {
                            field.set_text(digits);
                        }
                    }
                    if self.active_field == ActiveField::Search {
                        self.selected_idx = 0;
                    }
                    self.error = None;
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }

    fn render_input_field(
        &self,
        id: &'static str,
        label: &'static str,
        field_state: &TextFieldState,
        placeholder: &'static str,
        field: ActiveField,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = &self.theme;
        let active = self.active_field == field;
        let masked = field == ActiveField::VaultPassphrase;
        let weak = cx.entity().downgrade();

        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .child(label),
            )
            .child(render_text_field(
                id,
                field_state,
                placeholder,
                active,
                TextFieldStyle {
                    font_family: self.ui_font_family.clone(),
                    font_size: px(12.5),
                    height: px(32.0),
                    padding_x: px(10.0),
                    radius: px(6.0),
                    bg: theme.modal_input_bg(),
                    border: theme.modal_border(),
                    focused_border: theme.accent,
                    text_color: theme.text_primary,
                    placeholder_color: theme.text_muted,
                    caret_color: theme.accent,
                    selection_bg: theme.accent.opacity(0.32),
                    masked,
                },
                move |window, cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.active_field = field;
                            this.open_dropdown = None;
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                        });
                    }
                },
            ))
            .into_any_element()
    }

    fn render_locked_state(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = &self.theme;
        let sb = self.sidebar.read(cx);
        let exists = sb.vault_exists();
        let can_bio = sb.can_biometric_unlock();
        let bio_verifying = sb.biometric_verifying();
        let combined_err = self
            .error
            .clone()
            .or_else(|| sb.last_error().map(ToString::to_string));
        let vault_path = sb.vault_dir().to_string_lossy().into_owned();
        let remember = self.remember_in_keychain;

        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .flex_1()
            .px(px(40.0))
            .gap(px(14.0))
            .child(
                div()
                    .w(px(420.0))
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(
                        div()
                            .text_size(px(15.0))
                            .text_color(theme.text_primary)
                            .child(if exists {
                                "Unlock Encrypted Connection Vault"
                            } else {
                                "Create Encrypted Connection Vault"
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_muted)
                            .child(if exists {
                                format!(
                                    "Enter your master passphrase to unlock saved SSH hosts in {vault_path}."
                                )
                            } else {
                                format!(
                                    "Saved connections are stored end-to-end encrypted (one file per host for conflict-free sync) in {vault_path}."
                                )
                            }),
                    )
                    .child(self.render_input_field(
                        "conn-mgr-vault-pass",
                        "Master Passphrase",
                        &self.passphrase_buf,
                        if exists {
                            "Enter master passphrase"
                        } else {
                            "Choose a master passphrase (min 8 chars)"
                        },
                        ActiveField::VaultPassphrase,
                        cx,
                    ))
                    .child(
                        div()
                            .id("conn-mgr-keychain-toggle")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.remember_in_keychain = !this.remember_in_keychain;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.0))
                                    .border_1()
                                    .border_color(if remember {
                                        theme.accent
                                    } else {
                                        theme.chrome_border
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
                                    .child(if remember { "✓" } else { "" }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(if cfg!(target_os = "macos") {
                                        "Remember unlock key in macOS Keychain"
                                    } else {
                                        "Remember unlock key in OS Credential Manager"
                                    }),
                            ),
                    )
                    .when_some(combined_err, |el, err| {
                        el.child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .pt(px(4.0))
                            .when(can_bio, |row| {
                                let bio_name = crate::security::biometric_unlock_label();
                                row.child(
                                    div()
                                        .id("conn-mgr-biometric-btn")
                                        .px(px(14.0))
                                        .h(px(32.0))
                                        .rounded(px(6.0))
                                        .bg(theme.pill_tab_active_bg())
                                        .border_1()
                                        .border_color(theme.pill_tab_active_border())
                                        .flex()
                                        .items_center()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                            cx.stop_propagation();
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.error = None;
                                            this.sidebar.update(cx, |sb, cx| {
                                                sb.start_biometric_unlock(cx);
                                            });
                                            cx.notify();
                                            cx.stop_propagation();
                                        }))
                                        .child(if bio_verifying {
                                            format!("Verifying {bio_name}…")
                                        } else {
                                            format!("Unlock with {bio_name}")
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .id("conn-mgr-unlock-btn")
                                    .px(px(16.0))
                                    .h(px(32.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.5))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.submit_vault_passphrase(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if exists {
                                        "Unlock Vault"
                                    } else {
                                        "Create Vault"
                                    }),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_editor(&self, groups: &[HostGroup], cx: &mut Context<Self>) -> AnyElement {
        let theme = &self.theme;
        let editing_id = match self.view {
            ManagerView::Editor { editing_id } => editing_id,
            ManagerView::List => None,
        };
        let is_editing = editing_id.is_some();

        let all_hosts = self.sidebar.read(cx).snapshot().hosts.clone();
        let jump_candidates: Vec<(Option<Uuid>, String)> = std::iter::once((
            None,
            "Direct (No Jump Host)".to_string(),
        ))
        .chain(
            all_hosts
                .iter()
                .filter(|h| Some(h.id) != editing_id)
                .map(|h| (Some(h.id), format!("{} ({})", h.name, h.display_target()))),
        )
        .collect();
        let selected_jump_label = jump_candidates
            .iter()
            .find(|(id, _)| *id == self.edit_jump_host_id)
            .map(|(_, lbl)| lbl.clone())
            .unwrap_or_else(|| "Direct (No Jump Host)".to_string());

        let selected_group_name = self
            .edit_group_id
            .and_then(|gid| groups.iter().find(|g| g.id == gid))
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "None (Ungrouped)".to_string());

        let group_dropdown_open = self.open_dropdown == Some(EditorDropdown::Group);
        let ssh_key_dropdown_open = self.open_dropdown == Some(EditorDropdown::SshKey);
        let jump_dropdown_open = self.open_dropdown == Some(EditorDropdown::JumpHost);
        let group_options: Vec<(Option<Uuid>, String)> = std::iter::once((
            None,
            "None (Ungrouped)".to_string(),
        ))
        .chain(groups.iter().map(|g| (Some(g.id), g.name.clone())))
        .collect();

        let selected_ssh_key_display = match self.edit_ssh_key_fp.as_deref() {
            None => "Auto (All SSH Agent Keys)".to_string(),
            Some(fp) => {
                if let Some(found) = self.agent_keys.iter().find(|k| k.fingerprint == fp) {
                    format!("{} ({})", found.display_label(), found.algorithm)
                } else if let Some(lbl) = self.edit_ssh_key_label.as_deref().filter(|s| !s.is_empty()) {
                    lbl.to_string()
                } else {
                    fp.to_string()
                }
            }
        };
        let pinned_key_missing = self
            .edit_ssh_key_fp
            .as_deref()
            .is_some_and(|fp| !self.agent_keys.iter().any(|k| k.fingerprint == fp));

        div()
            .flex()
            .flex_col()
            .flex_1()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(18.0))
                    .py(px(12.0))
                    .border_b_1()
                    .border_color(theme.modal_border())
                    .child(
                        div()
                            .text_size(px(13.5))
                            .text_color(theme.text_primary)
                            .child(if is_editing {
                                "Edit Connection"
                            } else {
                                "New SSH Connection"
                            }),
                    )
                    .child(
                        div()
                            .id("conn-editor-back")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(theme.tab_hover_bg)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.button_hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.view = ManagerView::List;
                                    this.active_field = ActiveField::None;
                                    this.open_dropdown = None;
                                    this.error = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Back to list"),
                    ),
            )
            .child(
                div()
                    .id("conn-editor-scroll")
                    .flex_1()
                    .overflow_y_scroll().restrict_scroll_to_axis()
                    .p(px(18.0))
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(self.render_input_field(
                        "conn-edit-name",
                        "Display Name",
                        &self.edit_name,
                        "e.g. Production API (optional — defaults to hostname)",
                        ActiveField::EditName,
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(div().flex_1().child(self.render_input_field(
                                "conn-edit-host",
                                "Hostname or IP *",
                                &self.edit_hostname,
                                "prod.example.com or 10.0.0.5",
                                ActiveField::EditHostname,
                                cx,
                            )))
                            .child(div().w(px(110.0)).child(self.render_input_field(
                                "conn-edit-port",
                                "Port",
                                &self.edit_port,
                                "22",
                                ActiveField::EditPort,
                                cx,
                            ))),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(div().flex_1().child(self.render_input_field(
                                "conn-edit-user",
                                "Username",
                                &self.edit_username,
                                "root / deploy (defaults to system user)",
                                ActiveField::EditUsername,
                                cx,
                            )))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Group"),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .child(
                                                div()
                                                    .id("conn-edit-group-select")
                                                    .h(px(32.0))
                                                    .px(px(10.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.modal_input_bg())
                                                    .border_1()
                                                    .border_color(if group_dropdown_open {
                                                        theme.accent
                                                    } else {
                                                        theme.modal_border()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .cursor_pointer()
                                                    .hover(|h| h.border_color(theme.accent))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.active_field = ActiveField::None;
                                                            this.open_dropdown = if this.open_dropdown
                                                                == Some(EditorDropdown::Group)
                                                            {
                                                                None
                                                            } else {
                                                                Some(EditorDropdown::Group)
                                                            };
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(12.5))
                                                            .text_color(theme.text_primary)
                                                            .child(selected_group_name),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child(if group_dropdown_open {
                                                                "▴"
                                                            } else {
                                                                "▾"
                                                            }),
                                                    ),
                                            )
                                            .when(group_dropdown_open, |wrap| {
                                                let mut list = div()
                                                    .id("conn-edit-group-menu-list")
                                                    .max_h(px(200.0))
                                                    .overflow_y_scroll().restrict_scroll_to_axis()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0));
                                                for (idx, (gid, label)) in
                                                    group_options.iter().enumerate()
                                                {
                                                    let selected = *gid == self.edit_group_id;
                                                    let gid_copy = *gid;
                                                    list = list.child(
                                                        div()
                                                            .id(("conn-group-opt", idx))
                                                            .px(px(8.0))
                                                            .py(px(5.0))
                                                            .rounded(px(4.0))
                                                            .bg(if selected {
                                                                theme.button_hover_bg
                                                            } else {
                                                                gpui::transparent_black()
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .text_size(px(12.0))
                                                            .text_color(if selected {
                                                                theme.text_primary
                                                            } else {
                                                                theme.text_secondary
                                                            })
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.edit_group_id =
                                                                            gid_copy;
                                                                        this.open_dropdown = None;
                                                                        cx.notify();
                                                                        cx.stop_propagation();
                                                                    },
                                                                ),
                                                            )
                                                            .child(label.clone())
                                                            .when(selected, |r| {
                                                                r.child(
                                                                    div()
                                                                        .text_size(px(11.0))
                                                                        .text_color(theme.accent)
                                                                        .child("✓"),
                                                                )
                                                            }),
                                                    );
                                                }
                                                if group_options.len() == 1 {
                                                    list = list.child(
                                                        div()
                                                            .px(px(8.0))
                                                            .py(px(4.0))
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child("No groups created yet"),
                                                    );
                                                }
                                                let menu = div()
                                                    .id("conn-edit-group-menu")
                                                    .occlude()
                                                    .absolute()
                                                    .top(px(36.0))
                                                    .left_0()
                                                    .right_0()
                                                    .p(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.tab_active_bg)
                                                    .border_1()
                                                    .border_color(theme.modal_border())
                                                    .shadow_lg()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        |_, _, cx| {
                                                            cx.stop_propagation();
                                                        },
                                                    )
                                                    .child(list)
                                                    .child(
                                                        div()
                                                            .id("conn-group-opt-create")
                                                            .mt(px(2.0))
                                                            .pt(px(5.0))
                                                            .px(px(8.0))
                                                            .pb(px(4.0))
                                                            .border_t_1()
                                                            .border_color(theme.modal_border())
                                                            .rounded(px(4.0))
                                                            .text_size(px(11.5))
                                                            .text_color(theme.accent)
                                                            .cursor_pointer()
                                                            .hover(|h| h.bg(theme.button_hover_bg))
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.open_dropdown = None;
                                                                    this.group_dialog =
                                                                        Some(GroupDialog::Create);
                                                                    this.new_group_buf.clear();
                                                                    this.error = None;
                                                                    this.active_field =
                                                                        ActiveField::NewGroup;
                                                                    cx.notify();
                                                                    cx.stop_propagation();
                                                                }),
                                                            )
                                                            .child("+ New Group…"),
                                                    );
                                                wrap.child(deferred(menu).with_priority(10))
                                            }),
                                    ),
                            ),
                    )
                    // SSH Key selector (1Password / local SSH Agent keys)
                    .child(
                        div()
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
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("SSH Key (1Password / SSH Agent)"),
                                    )
                                    .when(!self.agent_keys.is_empty(), |row| {
                                        row.child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!(
                                                    "{} {} available",
                                                    self.agent_keys.len(),
                                                    if self.agent_keys.len() == 1 {
                                                        "key"
                                                    } else {
                                                        "keys"
                                                    }
                                                )),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .relative()
                                    .child(
                                        div()
                                            .id("conn-edit-ssh-key-select")
                                            .h(px(32.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(theme.modal_input_bg())
                                            .border_1()
                                            .border_color(if ssh_key_dropdown_open {
                                                theme.accent
                                            } else {
                                                theme.modal_border()
                                            })
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.0))
                                            .cursor_pointer()
                                            .hover(|h| h.border_color(theme.accent))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.active_field = ActiveField::None;
                                                    let opening = this.open_dropdown
                                                        != Some(EditorDropdown::SshKey);
                                                    this.open_dropdown = if opening {
                                                        if this.agent_keys.is_empty()
                                                            && !this.agent_keys_loading
                                                        {
                                                            this.refresh_agent_keys(cx);
                                                        }
                                                        Some(EditorDropdown::SshKey)
                                                    } else {
                                                        None
                                                    };
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_size(px(12.0))
                                                    .text_color(theme.text_primary)
                                                    .child(selected_ssh_key_display),
                                            )
                                            .child(
                                                div()
                                                    .flex_none()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(if ssh_key_dropdown_open {
                                                        "▴"
                                                    } else {
                                                        "▾"
                                                    }),
                                            ),
                                    )
                                    .when(ssh_key_dropdown_open, |wrap| {
                                        let auto_selected = self.edit_ssh_key_fp.is_none();
                                        let mut list = div()
                                            .id("conn-edit-ssh-key-menu-list")
                                            .max_h(px(200.0))
                                            .overflow_y_scroll().restrict_scroll_to_axis()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .child(
                                                div()
                                                    .id("conn-ssh-key-opt-auto")
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if auto_selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .text_size(px(12.0))
                                                    .text_color(if auto_selected {
                                                        theme.text_primary
                                                    } else {
                                                        theme.text_secondary
                                                    })
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.edit_ssh_key_fp = None;
                                                            this.edit_ssh_key_label = None;
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Auto (All SSH Agent Keys)")
                                                    .when(auto_selected, |r| {
                                                        r.child(
                                                            div()
                                                                .text_size(px(11.0))
                                                                .text_color(theme.accent)
                                                                .child("✓"),
                                                        )
                                                    }),
                                            );

                                        if pinned_key_missing
                                            && let Some(pinned_fp) = self.edit_ssh_key_fp.clone()
                                        {
                                            let missing_label = self
                                                .edit_ssh_key_label
                                                .clone()
                                                .unwrap_or_else(|| pinned_fp.clone());
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(theme.button_hover_bg)
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_col()
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(12.0))
                                                                    .text_color(theme.text_primary)
                                                                    .child(missing_label),
                                                            )
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(10.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child("Pinned key not currently offered by SSH Agent"),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_none()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.accent)
                                                            .child("✓"),
                                                    ),
                                            );
                                        }

                                        for (idx, key) in self.agent_keys.iter().enumerate() {
                                            let selected = self.edit_ssh_key_fp.as_deref()
                                                == Some(key.fingerprint.as_str());
                                            let fp_clone = key.fingerprint.clone();
                                            let label_clone = key.display_label();
                                            let stored_label = format!(
                                                "{} ({})",
                                                key.display_label(),
                                                key.algorithm
                                            );
                                            let meta_line = format!(
                                                "{} · {} · {}",
                                                key.algorithm,
                                                key.short_fingerprint(),
                                                key.source
                                            );
                                            list = list.child(
                                                div()
                                                    .id(("conn-ssh-key-opt", idx))
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.0))
                                                    .cursor_pointer()
                                                    .hover(|h| h.bg(theme.button_hover_bg))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_ssh_key_fp =
                                                                Some(fp_clone.clone());
                                                            this.edit_ssh_key_label =
                                                                Some(stored_label.clone());
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_col()
                                                            .gap(px(1.0))
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(12.0))
                                                                    .text_color(theme.text_primary)
                                                                    .child(label_clone),
                                                            )
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(10.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child(meta_line),
                                                            ),
                                                    )
                                                    .when(selected, |r| {
                                                        r.child(
                                                            div()
                                                                .flex_none()
                                                                .text_size(px(11.0))
                                                                .text_color(theme.accent)
                                                                .child("✓"),
                                                        )
                                                    }),
                                            );
                                        }

                                        if self.agent_keys_loading {
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child("Loading keys from 1Password / SSH Agent…"),
                                            );
                                        } else if self.agent_keys.is_empty() {
                                            let hint = self
                                                .agent_keys_error
                                                .clone()
                                                .unwrap_or_else(|| {
                                                    "No keys found — unlock 1Password SSH Agent or add keys with ssh-add."
                                                        .to_string()
                                                });
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(hint),
                                            );
                                        }

                                        let menu = div()
                                            .id("conn-edit-ssh-key-menu")
                                            .occlude()
                                            .absolute()
                                            .top(px(36.0))
                                            .left_0()
                                            .right_0()
                                            .p(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(theme.tab_active_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .shadow_lg()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .child(list)
                                            .child(
                                                div()
                                                    .id("conn-ssh-key-refresh")
                                                    .mt(px(2.0))
                                                    .pt(px(5.0))
                                                    .px(px(8.0))
                                                    .pb(px(4.0))
                                                    .border_t_1()
                                                    .border_color(theme.modal_border())
                                                    .rounded(px(4.0))
                                                    .text_size(px(11.5))
                                                    .text_color(theme.accent)
                                                    .cursor_pointer()
                                                    .hover(|h| h.bg(theme.button_hover_bg))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.refresh_agent_keys(cx);
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("↻ Refresh Keys from SSH Agent"),
                                            );

                                        wrap.child(deferred(menu).with_priority(10))
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Jump Host / Bastion"),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .child(
                                                div()
                                                    .id("conn-edit-jump-select")
                                                    .h(px(32.0))
                                                    .px(px(10.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.modal_input_bg())
                                                    .border_1()
                                                    .border_color(if jump_dropdown_open {
                                                        theme.accent
                                                    } else {
                                                        theme.modal_border()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .cursor_pointer()
                                                    .hover(|h| h.border_color(theme.accent))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.active_field = ActiveField::None;
                                                            this.open_dropdown = if this.open_dropdown
                                                                == Some(EditorDropdown::JumpHost)
                                                            {
                                                                None
                                                            } else {
                                                                Some(EditorDropdown::JumpHost)
                                                            };
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(12.0))
                                                            .text_color(theme.text_primary)
                                                            .child(selected_jump_label),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child(if jump_dropdown_open {
                                                                "▴"
                                                            } else {
                                                                "▾"
                                                            }),
                                                    ),
                                            )
                                            .when(jump_dropdown_open, |wrap| {
                                                let mut list = div()
                                                    .id("conn-edit-jump-menu-list")
                                                    .max_h(px(200.0))
                                                    .overflow_y_scroll().restrict_scroll_to_axis()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0));
                                                for (idx, (jid, label)) in
                                                    jump_candidates.iter().enumerate()
                                                {
                                                    let selected = *jid == self.edit_jump_host_id;
                                                    let jid_copy = *jid;
                                                    list = list.child(
                                                        div()
                                                            .id(("conn-jump-opt", idx))
                                                            .px(px(8.0))
                                                            .py(px(5.0))
                                                            .rounded(px(4.0))
                                                            .bg(if selected {
                                                                theme.button_hover_bg
                                                            } else {
                                                                gpui::transparent_black()
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap(px(6.0))
                                                            .text_size(px(12.0))
                                                            .text_color(if selected {
                                                                theme.text_primary
                                                            } else {
                                                                theme.text_secondary
                                                            })
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.edit_jump_host_id =
                                                                            jid_copy;
                                                                        this.open_dropdown = None;
                                                                        cx.notify();
                                                                        cx.stop_propagation();
                                                                    },
                                                                ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .min_w_0()
                                                                    .truncate()
                                                                    .child(label.clone()),
                                                            )
                                                            .when(selected, |r| {
                                                                r.child(
                                                                    div()
                                                                        .flex_none()
                                                                        .text_size(px(11.0))
                                                                        .text_color(theme.accent)
                                                                        .child("✓"),
                                                                )
                                                            }),
                                                    );
                                                }
                                                let mut menu = div()
                                                    .id("conn-edit-jump-menu")
                                                    .occlude()
                                                    .absolute()
                                                    .top(px(36.0))
                                                    .left_0()
                                                    .right_0()
                                                    .p(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.tab_active_bg)
                                                    .border_1()
                                                    .border_color(theme.modal_border())
                                                    .shadow_lg()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        |_, _, cx| {
                                                            cx.stop_propagation();
                                                        },
                                                    )
                                                    .child(list);
                                                if jump_candidates.len() == 1 {
                                                    menu = menu.child(
                                                        div()
                                                            .mt(px(2.0))
                                                            .pt(px(5.0))
                                                            .px(px(8.0))
                                                            .pb(px(3.0))
                                                            .border_t_1()
                                                            .border_color(theme.modal_border())
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child("No other saved hosts yet — save a bastion host first to tunnel through it."),
                                                    );
                                                }
                                                wrap.child(deferred(menu).with_priority(10))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Color Tag"),
                                    )
                                    .child({
                                        let mut row = div()
                                            .h(px(32.0))
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(6.0));
                                        let none_active = self.edit_color.is_none();
                                        row = row.child(
                                            div()
                                                .id("conn-color-none")
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .bg(theme.modal_input_bg())
                                                .border_1()
                                                .border_color(if none_active {
                                                    theme.accent
                                                } else {
                                                    theme.modal_border()
                                                })
                                                .text_size(px(10.5))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.edit_color = None;
                                                        this.open_dropdown = None;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("None"),
                                        );
                                        for &(id, _lbl, hex) in HOST_COLOR_PRESETS {
                                            let active = self.edit_color.as_deref() == Some(id);
                                            row = row.child(
                                                div()
                                                    .id(SharedString::from(format!("conn-color-{id}")))
                                                    .w(px(20.0))
                                                    .h(px(20.0))
                                                    .rounded_full()
                                                    .bg(rgb(hex))
                                                    .border_2()
                                                    .border_color(if active {
                                                        theme.text_primary
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .cursor_pointer()
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_color = Some(id.to_string());
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    ),
                                            );
                                        }
                                        row
                                    }),
                            ),
                    )
                    .child({
                        let tags_active = self.active_field == ActiveField::EditTags;
                        let tag_weak = cx.entity().downgrade();
                        let tag_placeholder = if self.edit_tags.is_empty() {
                            "Type a tag and press Enter (e.g. prod)…"
                        } else {
                            "Add tag…"
                        };
                        let mut chips_row = div()
                            .id("conn-edit-tags-box")
                            .min_h(px(34.0))
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(if tags_active {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(5.0))
                            .cursor_text()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.active_field = ActiveField::EditTags;
                                    this.open_dropdown = None;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            );
                        for (idx, tag) in self.edit_tags.iter().enumerate() {
                            chips_row = chips_row.child(
                                div()
                                    .id(("conn-edit-tag-chip", idx))
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(theme.tab_active_bg)
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .child(tag.clone())
                                    .child(
                                        div()
                                            .id(("conn-edit-tag-remove", idx))
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| h.text_color(theme.text_primary))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    if idx < this.edit_tags.len() {
                                                        this.edit_tags.remove(idx);
                                                    }
                                                    this.active_field = ActiveField::EditTags;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("×"),
                                    ),
                            );
                        }
                        chips_row = chips_row.child(
                            div().flex_1().min_w(px(120.0)).child(render_text_field(
                                "conn-edit-tags-input",
                                &self.edit_tag_input,
                                tag_placeholder,
                                tags_active,
                                TextFieldStyle {
                                    font_family: self.ui_font_family.clone(),
                                    font_size: px(12.5),
                                    height: px(24.0),
                                    padding_x: px(2.0),
                                    radius: px(4.0),
                                    bg: gpui::transparent_black(),
                                    border: gpui::transparent_black(),
                                    focused_border: gpui::transparent_black(),
                                    text_color: theme.text_primary,
                                    placeholder_color: theme.text_muted,
                                    caret_color: theme.accent,
                                    selection_bg: theme.accent.opacity(0.32),
                                    masked: false,
                                },
                                move |window, cx| {
                                    if let Some(entity) = tag_weak.upgrade() {
                                        entity.update(cx, |this, cx| {
                                            this.active_field = ActiveField::EditTags;
                                            this.open_dropdown = None;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            )),
                        );
                        div()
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
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Tags"),
                                    )
                                    .when(!self.edit_tags.is_empty(), |r| {
                                        r.child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!("{}/12", self.edit_tags.len())),
                                        )
                                    }),
                            )
                            .child(chips_row)
                    })
                    .child(self.render_input_field(
                        "conn-edit-notes",
                        "Notes",
                        &self.edit_notes,
                        "Optional description or reminder",
                        ActiveField::EditNotes,
                        cx,
                    ))
                    .child({
                        let fwd_agent = self.edit_forward_agent;
                        div()
                            .id("conn-edit-forward-agent")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .cursor_pointer()
                            .hover(|h| h.border_color(theme.accent))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.edit_forward_agent = !this.edit_forward_agent;
                                    this.open_dropdown = None;
                                    cx.notify();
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
                                            .child("Forward SSH Agent (ForwardAgent)"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Opt-in per host: allow remote git/ssh to request signatures from your local agent"),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if fwd_agent {
                                        theme.accent
                                    } else {
                                        theme.tab_hover_bg
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if fwd_agent {
                                        theme.accent_fg
                                    } else {
                                        theme.text_secondary
                                    })
                                    .child(if fwd_agent { "On" } else { "Off" }),
                            )
                    })
                    .when_some(self.error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .px(px(18.0))
                    .py(px(12.0))
                    .border_t_1()
                    .border_color(theme.modal_border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("conn-editor-cancel")
                                    .px(px(12.0))
                                    .h(px(30.0))
                                    .rounded(px(6.0))
                                    .bg(theme.tab_hover_bg)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.view = ManagerView::List;
                                            this.active_field = ActiveField::None;
                                            this.error = None;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("conn-editor-save")
                                    .px(px(14.0))
                                    .h(px(30.0))
                                    .rounded(px(6.0))
                                    .bg(theme.tab_hover_bg)
                                    .border_1()
                                    .border_color(theme.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.save_editor(false, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Save"),
                            )
                            .child(
                                div()
                                    .id("conn-editor-save-connect")
                                    .px(px(14.0))
                                    .h(px(30.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.0))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.save_editor(true, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Save & Connect"),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn open_context_menu(
        &mut self,
        target: ContextMenuTarget,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            self.context_menu = Some((target, pos));
            cx.notify();
            return;
        }
        let items = match &target {
            ContextMenuTarget::Host(_) => vec![
                NativeMenuItem::action(1, "Connect"),
                NativeMenuItem::action(2, "Split Right"),
                NativeMenuItem::action(3, "SFTP File Browser"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(4, "Edit Connection…"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(5, "Delete Connection"),
            ],
            ContextMenuTarget::Group(_) => vec![
                NativeMenuItem::action(10, "New Connection"),
                NativeMenuItem::action(11, "Rename Group…"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(12, "Delete Group"),
            ],
        };
        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self.context_menu = None;
            self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update_in(cx, |this, window, cx| match (&target, choice) {
                    (ContextMenuTarget::Host(host), 1) => {
                        cx.emit(ConnectionManagerEvent::Connect(host.clone()));
                    }
                    (ContextMenuTarget::Host(host), 2) => {
                        cx.emit(ConnectionManagerEvent::SplitRight(host.clone()));
                    }
                    (ContextMenuTarget::Host(host), 3) => {
                        cx.emit(ConnectionManagerEvent::OpenSftp(host.clone()));
                    }
                    (ContextMenuTarget::Host(host), 4) => {
                        this.open_edit_editor(host, cx);
                    }
                    (ContextMenuTarget::Host(host), 5) => {
                        this.confirm_delete_host = Some(host.id);
                        this.confirm_delete_group = None;
                        cx.notify();
                    }
                    (ContextMenuTarget::Group(group), 10) => {
                        this.group_filter = GroupFilter::Group(group.id);
                        this.open_new_editor(cx);
                    }
                    (ContextMenuTarget::Group(group), 11) => {
                        this.new_group_buf.set_text(group.name.clone());
                        this.new_group_buf.select_all();
                        this.group_dialog = Some(GroupDialog::Rename(group.clone()));
                        this.active_field = ActiveField::NewGroup;
                        this.error = None;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    }
                    (ContextMenuTarget::Group(group), 12) => {
                        this.confirm_delete_group = Some(group.id);
                        this.confirm_delete_host = None;
                        cx.notify();
                    }
                    _ => {}
                });
            }));
            cx.notify();
        }
    }

    fn render_context_menu(
        &self,
        target: ContextMenuTarget,
        pos: Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let viewport = window.viewport_size();
        let menu_w = 196.0_f32;
        let menu_h_est = match &target {
            ContextMenuTarget::Host(_) => 196.0_f32,
            ContextMenuTarget::Group(_) => 122.0_f32,
        };
        let left = f32::from(pos.x).clamp(8.0, (f32::from(viewport.width) - menu_w - 8.0).max(8.0));
        let top = f32::from(pos.y).clamp(
            8.0,
            (f32::from(viewport.height) - menu_h_est - 8.0).max(8.0),
        );

        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let sep_color = theme.modal_border();

        let menu_row = |id_name: &'static str, label: &'static str, danger: bool| {
            div()
                .id(id_name)
                .flex()
                .items_center()
                .justify_between()
                .px(px(9.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .cursor_default()
                .text_size(px(12.0))
                .text_color(if danger {
                    Hsla::from(rgb(0xfca5a5))
                } else {
                    text_primary
                })
                .hover(move |h| {
                    if danger {
                        h.bg(rgba(0xf8717124)).text_color(rgb(0xfca5a5))
                    } else {
                        h.bg(hover_bg).text_color(text_primary)
                    }
                })
                .child(label)
        };

        let separator = || div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color);

        let menu = div()
            .id("conn-ctx-menu")
            .occlude()
            .absolute()
            .left(px(left))
            .top(px(top))
            .w(px(menu_w))
            .p(px(5.0))
            .rounded(px(8.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(1.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_mouse_down(MouseButton::Right, |_, _, cx| {
                cx.stop_propagation();
            });

        let menu = match target {
            ContextMenuTarget::Host(host) => {
                let host_connect = host.clone();
                let host_split = host.clone();
                let host_sftp = host.clone();
                let host_edit = host.clone();
                let host_id = host.id;
                menu.child(menu_row("conn-ctx-connect", "Connect", false).on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.context_menu = None;
                        cx.emit(ConnectionManagerEvent::Connect(host_connect.clone()));
                        cx.stop_propagation();
                    }),
                ))
                .child(
                    menu_row("conn-ctx-split", "Split Right", false).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            cx.emit(ConnectionManagerEvent::SplitRight(host_split.clone()));
                            cx.stop_propagation();
                        }),
                    ),
                )
                .child(
                    menu_row("conn-ctx-sftp", "SFTP File Browser", false).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            cx.emit(ConnectionManagerEvent::OpenSftp(host_sftp.clone()));
                            cx.stop_propagation();
                        }),
                    ),
                )
                .child(separator())
                .child(
                    menu_row("conn-ctx-edit", "Edit Connection…", false).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            this.open_edit_editor(&host_edit, cx);
                            cx.stop_propagation();
                        }),
                    ),
                )
                .child(separator())
                .child(
                    menu_row("conn-ctx-delete-host", "Delete Connection", true).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            this.confirm_delete_host = Some(host_id);
                            this.confirm_delete_group = None;
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
                )
            }
            ContextMenuTarget::Group(group) => {
                let gid = group.id;
                let group_rename = group.clone();
                menu.child(
                    menu_row("conn-ctx-group-new-conn", "New Connection", false).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            this.group_filter = GroupFilter::Group(gid);
                            this.open_new_editor(cx);
                            cx.stop_propagation();
                        }),
                    ),
                )
                .child(
                    menu_row("conn-ctx-group-rename", "Rename Group…", false).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.context_menu = None;
                            this.new_group_buf.set_text(group_rename.name.clone());
                            this.new_group_buf.select_all();
                            this.group_dialog = Some(GroupDialog::Rename(group_rename.clone()));
                            this.active_field = ActiveField::NewGroup;
                            this.error = None;
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
                )
                .child(separator())
                .child(
                    menu_row("conn-ctx-group-delete", "Delete Group", true).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.context_menu = None;
                            this.confirm_delete_group = Some(gid);
                            this.confirm_delete_host = None;
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
                )
            }
        };

        div()
            .id("conn-ctx-menu-backdrop")
            .absolute()
            .inset_0()
            .cursor_default()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(menu)
            .into_any_element()
    }
}

impl Render for ConnectionManagerModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let unlocked = self.sidebar.read(cx).is_unlocked();

        let (all_hosts, groups) = if unlocked {
            let snap = self.sidebar.read(cx).snapshot();
            (snap.hosts.clone(), snap.groups.clone())
        } else {
            (Vec::new(), Vec::new())
        };

        let group_names: HashMap<Uuid, String> = groups
            .iter()
            .map(|g| (g.id, g.name.clone()))
            .collect();

        let total_count = all_hosts.len();
        let ungrouped_count = all_hosts.iter().filter(|h| h.group_id.is_none()).count();
        let mut group_counts: HashMap<Uuid, usize> = HashMap::new();
        for h in &all_hosts {
            if let Some(gid) = h.group_id {
                *group_counts.entry(gid).or_insert(0) += 1;
            }
        }

        let filtered = self.filtered_hosts(cx);
        if !filtered.is_empty() && self.selected_idx >= filtered.len() {
            self.selected_idx = filtered.len() - 1;
        } else if filtered.is_empty() {
            self.selected_idx = 0;
        }

        let body: AnyElement = if !unlocked {
            self.render_locked_state(cx)
        } else {
            // Left group rail
            let mut group_rows: Vec<AnyElement> = Vec::new();

            let all_selected = self.group_filter == GroupFilter::All;
            group_rows.push(
                div()
                    .id("conn-group-all")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(if all_selected {
                        theme.button_hover_bg
                    } else {
                        Hsla::from(rgba(0x00000000))
                    })
                    .text_size(px(12.0))
                    .text_color(if all_selected {
                        theme.text_primary
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.group_filter = GroupFilter::All;
                            this.view = ManagerView::List;
                            this.active_field = ActiveField::None;
                            this.selected_idx = 0;
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child("All Connections")
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(total_count.to_string()),
                    )
                    .into_any_element(),
            );

            if ungrouped_count > 0 || !groups.is_empty() {
                let ungrouped_selected = self.group_filter == GroupFilter::Ungrouped;
                group_rows.push(
                    div()
                        .id("conn-group-ungrouped")
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(if ungrouped_selected {
                            theme.button_hover_bg
                        } else {
                            Hsla::from(rgba(0x00000000))
                        })
                        .text_size(px(12.0))
                        .text_color(if ungrouped_selected {
                            theme.text_primary
                        } else {
                            theme.text_secondary
                        })
                        .cursor_pointer()
                        .hover(|h| h.bg(theme.button_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.group_filter = GroupFilter::Ungrouped;
                                this.view = ManagerView::List;
                                this.active_field = ActiveField::None;
                                this.selected_idx = 0;
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child("Ungrouped")
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(ungrouped_count.to_string()),
                        )
                        .into_any_element(),
                );
            }

            for (idx, group) in groups.iter().enumerate() {
                let gid = group.id;
                let gname = group.name.clone();
                let group_ctx = group.clone();
                let count = group_counts.get(&gid).copied().unwrap_or(0);
                let is_sel = self.group_filter == GroupFilter::Group(gid);
                let confirming = self.confirm_delete_group == Some(gid);

                group_rows.push(
                    div()
                        .id(("conn-group-item", idx))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(4.0))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(if is_sel {
                            theme.button_hover_bg
                        } else {
                            Hsla::from(rgba(0x00000000))
                        })
                        .text_size(px(12.0))
                        .text_color(if is_sel {
                            theme.text_primary
                        } else {
                            theme.text_secondary
                        })
                        .cursor_pointer()
                        .hover(|h| h.bg(theme.button_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.group_filter = GroupFilter::Group(gid);
                                this.view = ManagerView::List;
                                this.active_field = ActiveField::None;
                                this.selected_idx = 0;
                                this.context_menu = None;
                                this.confirm_delete_group = None;
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                this.focus_handle.focus(window, cx);
                                this.active_field = ActiveField::None;
                                this.open_dropdown = None;
                                this.confirm_delete_group = None;
                                this.confirm_delete_host = None;
                                this.open_context_menu(
                                    ContextMenuTarget::Group(group_ctx.clone()),
                                    ev.position,
                                    window,
                                    cx,
                                );
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(gname),
                        )
                        .child(if confirming {
                            div()
                                .id(("conn-group-del-confirm", idx))
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(4.0))
                                .bg(rgb(0xe06c75))
                                .text_size(px(10.0))
                                .text_color(rgb(0x0b0e14))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        let _ = this
                                            .sidebar
                                            .update(cx, |sb, cx| sb.delete_group(gid, cx));
                                        if this.group_filter == GroupFilter::Group(gid) {
                                            this.group_filter = GroupFilter::All;
                                        }
                                        this.confirm_delete_group = None;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Del?")
                                .into_any_element()
                        } else {
                            div()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(count.to_string())
                                .into_any_element()
                        })
                        .into_any_element(),
                );
            }

            let left_rail = div()
                .w(px(210.0))
                .h_full()
                .flex()
                .flex_col()
                .border_r_1()
                .border_color(theme.modal_border())
                .bg(theme.modal_sidebar_bg())
                .child(
                    div()
                        .px(px(12.0))
                        .pt(px(12.0))
                        .pb(px(6.0))
                        .text_size(px(10.5))
                        .text_color(theme.text_muted)
                        .child("GROUPS"),
                )
                .child(
                    div()
                        .id("conn-groups-scroll")
                        .flex_1()
                        .overflow_y_scroll().restrict_scroll_to_axis()
                        .px(px(6.0))
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .children(group_rows),
                )
                .child(
                    div()
                        .p(px(8.0))
                        .border_t_1()
                        .border_color(theme.modal_border())
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("conn-add-group-btn")
                                .h(px(28.0))
                                .px(px(10.0))
                                .rounded(px(5.0))
                                .bg(theme.tab_hover_bg)
                                .flex()
                                .items_center()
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
                                        this.context_menu = None;
                                        this.new_group_buf.clear();
                                        this.group_dialog = Some(GroupDialog::Create);
                                        this.active_field = ActiveField::NewGroup;
                                        this.error = None;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("+ New Group"),
                        ),
                );

            let right_panel: AnyElement = match &self.view {
                ManagerView::Editor { .. } => self.render_editor(&groups, cx),
                ManagerView::List => {
                    let search_active = self.active_field == ActiveField::Search;
                    let search_weak = cx.entity().downgrade();

                    let mut rows: Vec<AnyElement> = Vec::with_capacity(filtered.len());
                    for (idx, host) in filtered.iter().enumerate() {
                        let is_selected = idx == self.selected_idx;
                        let confirming_del = self.confirm_delete_host == Some(host.id);
                        let host_connect = host.clone();
                        let host_ctx = host.clone();
                        let host_split = host.clone();
                        let host_sftp = host.clone();
                        let host_edit = host.clone();
                        let host_id = host.id;
                        let group_badge = host
                            .group_id
                            .and_then(|gid| group_names.get(&gid))
                            .cloned();

                        rows.push(
                            div()
                                .id(("conn-host-row", idx))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .px(px(12.0))
                                .py(px(10.0))
                                .rounded(px(7.0))
                                .bg(if is_selected {
                                    theme.button_hover_bg
                                } else {
                                    theme.modal_card_bg()
                                })
                                .border_1()
                                .border_color(if is_selected {
                                    theme.accent
                                } else {
                                    theme.modal_border()
                                })
                                .cursor_pointer()
                                .hover(|h| h.bg(theme.button_hover_bg))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                                        this.selected_idx = idx;
                                        this.active_field = ActiveField::None;
                                        this.context_menu = None;
                                        if ev.click_count >= 2 {
                                            cx.emit(ConnectionManagerEvent::Connect(
                                                host_connect.clone(),
                                            ));
                                        }
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .on_mouse_down(
                                    MouseButton::Right,
                                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                        this.focus_handle.focus(window, cx);
                                        this.selected_idx = idx;
                                        this.active_field = ActiveField::None;
                                        this.open_dropdown = None;
                                        this.confirm_delete_host = None;
                                        this.confirm_delete_group = None;
                                        this.open_context_menu(
                                            ContextMenuTarget::Host(host_ctx.clone()),
                                            ev.position,
                                            window,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.0))
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .w(px(7.0))
                                                        .h(px(7.0))
                                                        .rounded(px(4.0))
                                                        .bg(host_color_hex(host.color.as_deref())
                                                            .map(|hex| rgb(hex).into())
                                                            .unwrap_or(theme.accent)),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(13.0))
                                                        .text_color(theme.text_primary)
                                                        .whitespace_nowrap()
                                                        .child(host.name.clone()),
                                                )
                                                .when(host.jump_host_id.is_some(), |el| {
                                                    el.child(
                                                        div()
                                                            .px(px(5.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(theme.badge_bg)
                                                            .text_size(px(10.0))
                                                            .text_color(theme.accent)
                                                            .child("Jump"),
                                                    )
                                                })
                                                .when_some(group_badge, |el, gname| {
                                                    el.child(
                                                        div()
                                                            .px(px(6.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(theme.tab_hover_bg)
                                                            .text_size(px(10.0))
                                                            .text_color(theme.text_secondary)
                                                            .whitespace_nowrap()
                                                            .child(gname),
                                                    )
                                                })
                                                .children(host.tags.iter().take(4).map(|tag| {
                                                    div()
                                                        .px(px(5.0))
                                                        .py(px(1.0))
                                                        .rounded(px(4.0))
                                                        .border_1()
                                                        .border_color(theme.modal_border())
                                                        .text_size(px(10.0))
                                                        .text_color(theme.text_muted)
                                                        .whitespace_nowrap()
                                                        .child(format!("#{tag}"))
                                                })),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .text_size(px(11.5))
                                                        .text_color(theme.text_secondary)
                                                        .whitespace_nowrap()
                                                        .child(host.display_target()),
                                                )
                                                .when(!host.notes.is_empty(), |el| {
                                                    el.child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_ellipsis()
                                                            .child(format!("· {}", host.notes)),
                                                    )
                                                }),
                                        ),
                                )
                                .child(if confirming_del {
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .id(("conn-host-del-yes", idx))
                                                .px(px(8.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(rgb(0xe06c75))
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.0))
                                                .text_color(rgb(0x0b0e14))
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        let _ = this.sidebar.update(cx, |sb, cx| {
                                                            sb.delete_host(host_id, cx)
                                                        });
                                                        this.confirm_delete_host = None;
                                                        this.status =
                                                            Some("Connection deleted".to_string());
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Confirm Delete"),
                                        )
                                        .child(
                                            div()
                                                .id(("conn-host-del-no", idx))
                                                .px(px(8.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(theme.tab_hover_bg)
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.0))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.confirm_delete_host = None;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Cancel"),
                                        )
                                        .into_any_element()
                                } else {
                                    let host_connect_btn = host.clone();
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .id(("conn-btn-connect", idx))
                                                .px(px(9.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(theme.accent)
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.0))
                                                .text_color(theme.accent_fg)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |_, _, _, cx| {
                                                        cx.emit(ConnectionManagerEvent::Connect(
                                                            host_connect_btn.clone(),
                                                        ));
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Connect"),
                                        )
                                        .child(
                                            div()
                                                .id(("conn-btn-split", idx))
                                                .px(px(7.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(theme.tab_hover_bg)
                                                .flex()
                                                .items_center()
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
                                                            ConnectionManagerEvent::SplitRight(
                                                                host_split.clone(),
                                                            ),
                                                        );
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Split"),
                                        )
                                        .child(
                                            div()
                                                .id(("conn-btn-sftp", idx))
                                                .px(px(7.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(theme.tab_hover_bg)
                                                .flex()
                                                .items_center()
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
                                                        cx.emit(ConnectionManagerEvent::OpenSftp(
                                                            host_sftp.clone(),
                                                        ));
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("SFTP"),
                                        )
                                        .child(
                                            div()
                                                .id(("conn-btn-edit", idx))
                                                .px(px(7.0))
                                                .h(px(26.0))
                                                .rounded(px(5.0))
                                                .bg(theme.tab_hover_bg)
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.0))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .hover(|h| {
                                                    h.bg(theme.button_hover_bg)
                                                        .text_color(theme.text_primary)
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.open_edit_editor(&host_edit, cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Edit"),
                                        )
                                        .into_any_element()
                                })
                                .into_any_element(),
                        );
                    }

                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .px(px(14.0))
                                .py(px(10.0))
                                .border_b_1()
                                .border_color(theme.modal_border())
                                .child(
                                    div().flex_1().min_w_0().child(render_text_field(
                                        "conn-search-box",
                                        &self.search_buf,
                                        "Search connections, hostname, user, or tag…",
                                        search_active,
                                        TextFieldStyle {
                                            font_family: self.ui_font_family.clone(),
                                            font_size: px(12.5),
                                            height: px(32.0),
                                            padding_x: px(10.0),
                                            radius: px(6.0),
                                            bg: theme.modal_input_bg(),
                                            border: theme.modal_border(),
                                            focused_border: theme.accent,
                                            text_color: theme.text_primary,
                                            placeholder_color: theme.text_muted,
                                            caret_color: theme.accent,
                                            selection_bg: theme.accent.opacity(0.32),
                                            masked: false,
                                        },
                                        move |window, cx| {
                                            if let Some(entity) = search_weak.upgrade() {
                                                entity.update(cx, |this, cx| {
                                                    this.active_field = ActiveField::Search;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                });
                                            }
                                        },
                                    )),
                                )
                                .child(
                                    div()
                                        .id("conn-new-host-btn")
                                        .px(px(12.0))
                                        .h(px(32.0))
                                        .rounded(px(6.0))
                                        .bg(theme.accent)
                                        .flex()
                                        .items_center()
                                        .text_size(px(12.0))
                                        .text_color(theme.accent_fg)
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.open_new_editor(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("+ New Connection"),
                                ),
                        )
                        .child(if rows.is_empty() {
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap(px(10.0))
                                .px(px(24.0))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .text_color(theme.text_secondary)
                                        .child(if self.search_buf.is_empty() {
                                            "No saved connections yet"
                                        } else {
                                            "No connections match your search"
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_muted)
                                        .child("Save SSH hosts encrypted in your sync vault, or import from Settings."),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(8.0))
                                        .pt(px(4.0))
                                        .child(
                                            div()
                                                .id("conn-empty-new")
                                                .px(px(12.0))
                                                .h(px(30.0))
                                                .rounded(px(6.0))
                                                .bg(theme.accent)
                                                .flex()
                                                .items_center()
                                                .text_size(px(12.0))
                                                .text_color(theme.accent_fg)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.open_new_editor(cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("+ New Connection"),
                                        ),
                                )
                                .into_any_element()
                        } else {
                            div()
                                .id("conn-mgr-hosts-scroll")
                                .flex_1()
                                .overflow_y_scroll().restrict_scroll_to_axis()
                                .p(px(12.0))
                                .flex()
                                .flex_col()
                                .gap(px(7.0))
                                .children(rows)
                                .into_any_element()
                        })
                        .when_some(
                            self.error.clone().or_else(|| self.status.clone()),
                            |el, msg| {
                                let is_err = self.error.is_some();
                                el.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .px(px(14.0))
                                        .py(px(8.0))
                                        .border_t_1()
                                        .border_color(theme.modal_border())
                                        .text_size(px(11.0))
                                        .text_color(if is_err {
                                            Hsla::from(rgb(0xe06c75))
                                        } else {
                                            theme.text_muted
                                        })
                                        .child(msg),
                                )
                            },
                        )
                        .into_any_element()
                }
            };

            div()
                .flex()
                .flex_1()
                .overflow_hidden()
                .child(left_rail)
                .child(right_panel)
                .into_any_element()
        };

        div()
            .id("conn-mgr-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    let mut changed = false;
                    if this.active_field != ActiveField::None {
                        this.active_field = ActiveField::None;
                        changed = true;
                    }
                    if this.open_dropdown.take().is_some() {
                        changed = true;
                    }
                    if this.context_menu.take().is_some() {
                        changed = true;
                    }
                    if this.confirm_delete_host.take().is_some()
                        || this.confirm_delete_group.take().is_some()
                    {
                        changed = true;
                    }
                    if changed {
                        cx.notify();
                    }
                    cx.stop_propagation();
                }),
            )
            .absolute()
            .inset_0()
            .bg(theme.overlay_backdrop)
            .flex()
            .items_center()
            .justify_center()
            .font_family(ui_font)
            .child(
                div()
                    .id("conn-mgr-card")
                    .occlude()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.focus_handle.focus(window, cx);
                            let mut changed = false;
                            if this.active_field != ActiveField::None {
                                this.active_field = ActiveField::None;
                                changed = true;
                            }
                            if this.open_dropdown.take().is_some() {
                                changed = true;
                            }
                            if this.context_menu.take().is_some() {
                                changed = true;
                            }
                            if this.confirm_delete_host.take().is_some()
                                || this.confirm_delete_group.take().is_some()
                            {
                                changed = true;
                            }
                            if changed {
                                cx.notify();
                            }
                            cx.stop_propagation();
                        }),
                    )
                    .w(px(860.0))
                    .h(px(580.0))
                    .max_w(px(940.0))
                    .max_h(px(640.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    // Modal title bar
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(16.0))
                            .py(px(11.0))
                            .border_b_1()
                            .border_color(theme.modal_border())
                            .bg(theme.modal_sidebar_bg())
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.0))
                                    .child(
                                        div()
                                            .text_size(px(14.0))
                                            .text_color(theme.text_primary)
                                            .child("Connection Manager"),
                                    )
                                    .child(
                                        div()
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.modal_card_bg())
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .text_size(px(10.5))
                                            .text_color(theme.text_secondary)
                                            .child(if unlocked {
                                                "Encrypted Vault"
                                            } else {
                                                "Vault Locked"
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .id("conn-mgr-close")
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .text_size(px(14.0))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.passphrase_buf.zeroize();
                                            cx.emit(ConnectionManagerEvent::Close);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    )
                    .child(body),
            )
            .when_some(self.group_dialog.clone(), |el, dialog| {
                let active = self.active_field == ActiveField::NewGroup;
                let group_weak = cx.entity().downgrade();
                let popup_err = self.error.clone();
                let (title, subtitle, submit_label) = match dialog {
                    GroupDialog::Create => (
                        "New Group",
                        "Organize saved SSH connections into a group.",
                        "Create Group",
                    ),
                    GroupDialog::Rename(_) => (
                        "Rename Group",
                        "Choose a new name for this group.",
                        "Save Name",
                    ),
                };
                el.child(
                    div()
                        .id("conn-new-group-backdrop")
                        .occlude()
                        .absolute()
                        .inset_0()
                        .bg(rgba(0x00000088))
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.group_dialog = None;
                                this.new_group_buf.clear();
                                this.active_field = ActiveField::None;
                                this.error = None;
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .id("conn-new-group-modal")
                                .w(px(380.0))
                                .p(px(18.0))
                                .rounded(px(10.0))
                                .bg(theme.modal_bg())
                                .border_1()
                                .border_color(theme.modal_border())
                                .shadow_lg()
                                .flex()
                                .flex_col()
                                .gap(px(12.0))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, window, cx| {
                                        this.focus_handle.focus(window, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .text_size(px(14.0))
                                                .text_color(theme.text_primary)
                                                .child(title),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_muted)
                                                .child(subtitle),
                                        ),
                                )
                                .child(render_text_field(
                                    "conn-new-group-input",
                                    &self.new_group_buf,
                                    "e.g. Production, Databases, Personal",
                                    active,
                                    TextFieldStyle {
                                        font_family: self.ui_font_family.clone(),
                                        font_size: px(12.5),
                                        height: px(34.0),
                                        padding_x: px(10.0),
                                        radius: px(6.0),
                                        bg: theme.modal_input_bg(),
                                        border: theme.modal_border(),
                                        focused_border: theme.accent,
                                        text_color: theme.text_primary,
                                        placeholder_color: theme.text_muted,
                                        caret_color: theme.accent,
                                        selection_bg: theme.accent.opacity(0.32),
                                        masked: false,
                                    },
                                    move |window, cx| {
                                        if let Some(entity) = group_weak.upgrade() {
                                            entity.update(cx, |this, cx| {
                                                this.active_field = ActiveField::NewGroup;
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                            });
                                        }
                                    },
                                ))
                                .when_some(popup_err, |card, err| {
                                    card.child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(rgb(0xe06c75))
                                            .child(err),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_end()
                                        .gap(px(8.0))
                                        .pt(px(2.0))
                                        .child(
                                            div()
                                                .id("conn-new-group-cancel")
                                                .px(px(12.0))
                                                .h(px(30.0))
                                                .rounded(px(6.0))
                                                .bg(theme.tab_hover_bg)
                                                .flex()
                                                .items_center()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .hover(|h| h.bg(theme.button_hover_bg))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.group_dialog = None;
                                                        this.new_group_buf.clear();
                                                        this.active_field = ActiveField::None;
                                                        this.error = None;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Cancel"),
                                        )
                                        .child(
                                            div()
                                                .id("conn-new-group-save")
                                                .px(px(14.0))
                                                .h(px(30.0))
                                                .rounded(px(6.0))
                                                .bg(theme.accent)
                                                .flex()
                                                .items_center()
                                                .text_size(px(12.0))
                                                .text_color(theme.accent_fg)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.submit_group_dialog(cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child(submit_label),
                                        ),
                                ),
                        ),
                )
            })
            .when_some(self.context_menu.clone(), |el, (target, pos)| {
                el.child(self.render_context_menu(target, pos, window, cx))
            })
    }
}
