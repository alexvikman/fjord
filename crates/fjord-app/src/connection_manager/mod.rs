//! Dedicated Connection Manager modal: organize, search, create, edit, and launch saved SSH hosts.

mod editor;
mod views;
use std::collections::HashMap;

use fjord_ssh::SshProxyConfig;
use fjord_ssh::agent::{AgentKeyInfo, list_agent_keys_blocking};
use fjord_ssh::ssh::{
    format_ssh_env_vars, parse_ssh_env_vars, sanitize_terminal_text, validate_ssh_host,
    validate_ssh_username,
};
use fjord_vault::{HostGroup, HostProfile};
use gpui::{
    AnyElement, App, Context, Entity, EventEmitter, FocusHandle, Focusable, FontWeight, Hsla,
    KeyDownEvent, MouseButton, Pixels, Point, SharedString, Subscription, Task, Window, deferred,
    div, prelude::*, px, rgb, rgba,
};
use uuid::Uuid;

use crate::native_menu::{self, NativeMenuItem};
use crate::sidebar::VaultSidebar;
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{HOST_COLOR_PRESETS, Theme, host_color_hex};

/// Where the primary Connect action in `ConnectionManagerModal` should launch the chosen SSH host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionManagerTarget {
    /// Default mode (opened from titlebar `Hosts` or shortcut): Connect opens a new tab,
    /// with optional in-pane and split-pane actions alongside.
    NewTab { can_connect_in_pane: bool },
    /// Pane-targeted mode (opened via right-click "Connect SSH in This Pane…" or pane header):
    /// Connect replaces the target pane in-place.
    ReplacePane,
}

/// Events emitted by `ConnectionManagerModal` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum ConnectionManagerEvent {
    Connect(HostProfile),
    ConnectInPane(HostProfile),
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
    Host(Box<HostProfile>),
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
    ColorScheme,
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
    EditPassword,
    EditTags,
    EditProxy,
    EditEnv,
    EditPortForwards,
    EditStartupCommand,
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
    target: ConnectionManagerTarget,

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
    edit_password: TextFieldState,
    edit_group_id: Option<Uuid>,
    edit_color: Option<String>,
    edit_jump_host_id: Option<Uuid>,
    edit_ssh_key_fp: Option<String>,
    edit_ssh_key_label: Option<String>,
    edit_vault_key_id: Option<Uuid>,
    edit_forward_agent: bool,
    edit_tags: Vec<String>,
    edit_tag_input: TextFieldState,
    edit_proxy: TextFieldState,
    edit_env: TextFieldState,
    edit_port_forwards: TextFieldState,
    edit_startup_command: TextFieldState,
    edit_tunnel_only: bool,
    edit_color_scheme: Option<String>,
    edit_auto_log: bool,
    edit_notes: TextFieldState,
    available_schemes: Vec<String>,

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
        self.edit_password.zeroize();
        self.edit_proxy.zeroize();
        self.edit_env.zeroize();
        self.edit_port_forwards.zeroize();
        self.edit_startup_command.zeroize();
    }
}

impl ConnectionManagerModal {
    pub fn new(
        sidebar: Entity<VaultSidebar>,
        target: ConnectionManagerTarget,
        theme: Theme,
        ui_font_family: SharedString,
        available_schemes: Vec<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let unlocked = sidebar.read(cx).is_unlocked();
        let remember_in_keychain = sidebar.read(cx).remember_in_keychain();
        let sidebar_obs = cx.observe(&sidebar, |this, sb, cx| {
            let is_unlocked = sb.read(cx).is_unlocked();
            if is_unlocked && this.active_field == ActiveField::VaultPassphrase {
                this.active_field = ActiveField::None;
                this.passphrase_buf.zeroize();
                this.error = None;
            } else if !is_unlocked {
                // Scrub any open host-editor credentials and return immediately to the lock screen
                // when Auto-Lock or manual lock triggers while Connection Manager is open.
                this.edit_password.zeroize();
                this.edit_proxy.zeroize();
                this.edit_env.zeroize();
                this.edit_port_forwards.zeroize();
                this.edit_startup_command.zeroize();
                this.edit_tunnel_only = false;
                this.edit_color_scheme = None;
                this.edit_auto_log = false;
                this.edit_name.clear();
                this.edit_hostname.clear();
                this.edit_port.set_text("22");
                this.edit_username.clear();
                this.edit_notes.clear();
                this.edit_tags.clear();
                this.edit_tag_input.clear();
                this.edit_group_id = None;
                this.edit_color = None;
                this.edit_jump_host_id = None;
                this.edit_ssh_key_fp = None;
                this.edit_ssh_key_label = None;
                this.edit_vault_key_id = None;
                this.edit_forward_agent = false;
                this.context_menu = None;
                this.group_dialog = None;
                this.open_dropdown = None;
                this.confirm_delete_host = None;
                this.confirm_delete_group = None;
                this.view = ManagerView::List;
                this.active_field = ActiveField::VaultPassphrase;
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
            target,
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
            remember_in_keychain,
            search_buf: TextFieldState::new(),
            new_group_buf: TextFieldState::new(),
            edit_name: TextFieldState::new(),
            edit_hostname: TextFieldState::new(),
            edit_port: TextFieldState::with_text("22"),
            edit_username: TextFieldState::new(),
            edit_password: TextFieldState::new(),
            edit_group_id: None,
            edit_color: None,
            edit_jump_host_id: None,
            edit_ssh_key_fp: None,
            edit_ssh_key_label: None,
            edit_vault_key_id: None,
            edit_forward_agent: false,
            edit_tags: Vec::new(),
            edit_tag_input: TextFieldState::new(),
            edit_proxy: TextFieldState::new(),
            edit_env: TextFieldState::new(),
            edit_port_forwards: TextFieldState::new(),
            edit_startup_command: TextFieldState::new(),
            edit_tunnel_only: false,
            edit_color_scheme: None,
            edit_auto_log: false,
            edit_notes: TextFieldState::new(),
            available_schemes,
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

    pub fn is_entering_secret(&self, cx: &App) -> bool {
        !self.sidebar.read(cx).is_unlocked()
            || matches!(
                self.active_field,
                ActiveField::EditPassword | ActiveField::EditProxy
            )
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
        self.edit_password.zeroize();
        self.edit_group_id = match self.group_filter {
            GroupFilter::Group(gid) => Some(gid),
            _ => None,
        };
        self.edit_color = None;
        self.edit_jump_host_id = None;
        self.edit_ssh_key_fp = None;
        self.edit_ssh_key_label = None;
        self.edit_vault_key_id = None;
        self.edit_forward_agent = false;
        self.edit_tags.clear();
        self.edit_tag_input.clear();
        self.edit_proxy.zeroize();
        self.edit_env.zeroize();
        self.edit_port_forwards.zeroize();
        self.edit_startup_command.zeroize();
        self.edit_tunnel_only = false;
        self.edit_color_scheme = None;
        self.edit_auto_log = false;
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
        self.edit_password.zeroize();
        if let Some(pwd) = host.password.as_deref().filter(|p| !p.is_empty()) {
            self.edit_password.set_text(pwd.to_string());
        }
        self.edit_group_id = host.group_id;
        self.edit_color = host.color.clone();
        self.edit_jump_host_id = host.jump_host_id;
        self.edit_ssh_key_fp = host.ssh_key_fingerprint.clone();
        self.edit_ssh_key_label = host.ssh_key_label.clone();
        self.edit_vault_key_id = host.vault_key_id;
        self.edit_forward_agent = host.forward_agent;
        self.edit_tags = host.tags.clone();
        self.edit_tag_input.clear();
        self.edit_proxy.zeroize();
        if let Some(proxy) = host.proxy.as_deref().filter(|p| !p.trim().is_empty()) {
            self.edit_proxy.set_text(proxy.to_string());
        }
        self.edit_env.zeroize();
        if !host.env_vars.is_empty() {
            self.edit_env.set_text(format_ssh_env_vars(&host.env_vars));
        }
        self.edit_port_forwards.zeroize();
        if !host.port_forwards.is_empty() {
            self.edit_port_forwards
                .set_text(fjord_vault::format_host_port_forwards(&host.port_forwards));
        }
        self.edit_startup_command.zeroize();
        if let Some(cmd) = host
            .startup_command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.edit_startup_command.set_text(cmd.to_string());
        }
        self.edit_tunnel_only = host.tunnel_only;
        self.edit_color_scheme = host.color_scheme.clone();
        self.edit_auto_log = host.auto_log_session;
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
        let proxy_raw = zeroize::Zeroizing::new(self.edit_proxy.text());
        let proxy_trimmed = proxy_raw.trim();
        let proxy = if proxy_trimmed.is_empty() {
            None
        } else {
            if let Err(err) = SshProxyConfig::parse(proxy_trimmed) {
                self.error = Some(err);
                self.active_field = ActiveField::EditProxy;
                cx.notify();
                return;
            }
            Some(proxy_trimmed.to_string())
        };
        drop(proxy_raw);

        let env_raw = self.edit_env.text();
        let env_vars = match parse_ssh_env_vars(&env_raw) {
            Ok(vars) => vars,
            Err(err) => {
                self.error = Some(err);
                self.active_field = ActiveField::EditEnv;
                cx.notify();
                return;
            }
        };

        let forwards_raw = self.edit_port_forwards.text();
        let port_forwards = match fjord_vault::parse_host_port_forwards(&forwards_raw) {
            Ok(fwds) => fwds,
            Err(err) => {
                self.error = Some(err);
                self.active_field = ActiveField::EditPortForwards;
                cx.notify();
                return;
            }
        };

        let startup_raw = self.edit_startup_command.text();
        let startup_trimmed = startup_raw.trim();
        let startup_command = if startup_trimmed.is_empty() {
            None
        } else {
            if startup_trimmed.len() > 4096 {
                self.error = Some("Startup command is too long (max 4096 bytes)".to_string());
                self.active_field = ActiveField::EditStartupCommand;
                cx.notify();
                return;
            }
            if startup_trimmed.contains('\0') {
                self.error = Some("Startup command contains invalid characters".to_string());
                self.active_field = ActiveField::EditStartupCommand;
                cx.notify();
                return;
            }
            Some(startup_trimmed.to_string())
        };

        let notes = sanitize_terminal_text(self.edit_notes.text().trim());

        let editing_id = match self.view {
            ManagerView::Editor { editing_id } => editing_id,
            ManagerView::List => None,
        };

        let profile_id = editing_id.unwrap_or_else(Uuid::new_v4);
        let jump_host_id = self.edit_jump_host_id.filter(|&jid| jid != profile_id);
        let password_raw = zeroize::Zeroizing::new(self.edit_password.text());
        let password = if password_raw.is_empty() {
            None
        } else {
            Some(password_raw.to_string())
        };
        drop(password_raw);
        let profile = HostProfile {
            id: profile_id,
            name: name.clone(),
            hostname,
            port,
            username,
            password,
            group_id: self.edit_group_id,
            tags,
            color: self.edit_color.clone(),
            jump_host_id,
            forward_agent: self.edit_forward_agent,
            ssh_key_fingerprint: self.edit_ssh_key_fp.clone(),
            ssh_key_label: self.edit_ssh_key_label.clone(),
            vault_key_id: self.edit_vault_key_id,
            proxy,
            env_vars,
            port_forwards,
            startup_command,
            tunnel_only: self.edit_tunnel_only,
            color_scheme: self.edit_color_scheme.clone(),
            auto_log_session: self.edit_auto_log,
            notes,
            updated_at: 0,
            deleted: false,
        };

        let res = self
            .sidebar
            .update(cx, |sb, cx| sb.save_host(profile.clone(), cx));
        match res {
            Ok(()) => {
                self.edit_password.zeroize();
                self.edit_proxy.zeroize();
                self.edit_env.zeroize();
                self.edit_port_forwards.zeroize();
                self.edit_startup_command.zeroize();
                self.error = None;
                self.view = ManagerView::List;
                self.active_field = ActiveField::None;
                self.status = Some(if editing_id.is_some() {
                    format!("Updated connection `{name}`")
                } else {
                    format!("Saved connection `{name}`")
                });
                if and_connect {
                    if matches!(self.target, ConnectionManagerTarget::ReplacePane) {
                        cx.emit(ConnectionManagerEvent::ConnectInPane(profile));
                    } else {
                        cx.emit(ConnectionManagerEvent::Connect(profile));
                    }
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
            ActiveField::EditPassword => Some((&self.edit_password, true)),
            ActiveField::EditTags => Some((&self.edit_tag_input, false)),
            ActiveField::EditProxy => Some((&self.edit_proxy, self.edit_proxy.text().contains('@'))),
            ActiveField::EditEnv => Some((&self.edit_env, false)),
            ActiveField::EditPortForwards => Some((&self.edit_port_forwards, false)),
            ActiveField::EditStartupCommand => Some((&self.edit_startup_command, false)),
            ActiveField::EditNotes => Some((&self.edit_notes, false)),
        }
    }

    fn cycle_editor_field(&mut self, forward: bool) {
        const ORDER: [ActiveField; 11] = [
            ActiveField::EditName,
            ActiveField::EditHostname,
            ActiveField::EditPort,
            ActiveField::EditUsername,
            ActiveField::EditPassword,
            ActiveField::EditTags,
            ActiveField::EditProxy,
            ActiveField::EditEnv,
            ActiveField::EditPortForwards,
            ActiveField::EditStartupCommand,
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
                    self.edit_password.zeroize();
                    self.edit_proxy.zeroize();
                    self.edit_env.zeroize();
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
                        } else if matches!(self.target, ConnectionManagerTarget::ReplacePane) {
                            cx.emit(ConnectionManagerEvent::ConnectInPane(host));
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

}
