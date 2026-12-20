//! Collapsible Host Manager & Encrypted Vault sidebar.

use std::collections::HashSet;
use std::time::Duration;

use fjord_ssh::ssh::SshConfig;
use fjord_vault::{
    HostGroup, HostProfile, LocalAppConfig, PortForwardRule, Snippet, VaultSnapshot, VaultStore,
    VaultWatcher, expand_user_path,
};
use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    PathPromptOptions, SharedString, Task, Window, div, prelude::*, px,
};
use tracing::{debug, warn};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::theme::Theme;

/// Events emitted by the sidebar up to `Workspace`.
#[derive(Debug, Clone)]
pub enum SidebarEvent {
    ConnectHost(HostProfile),
    RunSnippet(Snippet),
    VaultChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarMode {
    Browse,
    AddHost,
    AddGroup,
    SyncFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveInput {
    None,
    Passphrase,
    Search,
    HostName,
    HostTarget,
    GroupName,
    SyncPath,
}

/// Sidebar view managing encrypted hosts, groups, and sync-folder watching.
pub struct VaultSidebar {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    config: LocalAppConfig,
    store: VaultStore,
    _watcher: Option<VaultWatcher>,
    _watch_task: Option<Task<()>>,
    _browse_task: Option<Task<()>>,
    _biometric_probe_task: Option<Task<()>>,
    _biometric_task: Option<Task<()>>,
    biometrics_available: bool,
    biometric_verifying: bool,

    mode: SidebarMode,
    active_input: ActiveInput,
    needs_focus_on_open: bool,
    selected_host_idx: usize,
    collapsed_groups: HashSet<Uuid>,

    // Form buffers
    passphrase_buf: String,
    search_buf: String,
    host_name_buf: String,
    host_target_buf: String,
    host_group_idx: Option<usize>,
    group_name_buf: String,
    sync_path_buf: String,
    status_message: Option<String>,
    error_message: Option<String>,
}

impl EventEmitter<SidebarEvent> for VaultSidebar {}

impl Focusable for VaultSidebar {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for VaultSidebar {
    fn drop(&mut self) {
        self.passphrase_buf.zeroize();
    }
}

impl VaultSidebar {
    pub fn new(theme: Theme, ui_font_family: SharedString, cx: &mut Context<Self>) -> Self {
        let config = LocalAppConfig::load();
        let sync_path_buf = config.vault_dir.to_string_lossy().into_owned();
        let mut store = VaultStore::open(&config.vault_dir);

        if config.remember_in_keychain && !config.require_biometric_unlock && store.exists() {
            match store.try_unlock_from_keychain() {
                Ok(true) => debug!("unlocked vault silently from OS keychain"),
                Ok(false) => {}
                Err(err) => warn!("keychain unlock attempt failed: {err}"),
            }
        }

        let focus_handle = cx.focus_handle();
        let mut sidebar = Self {
            theme,
            ui_font_family,
            focus_handle,
            config,
            store,
            _watcher: None,
            _watch_task: None,
            _browse_task: None,
            _biometric_probe_task: None,
            _biometric_task: None,
            biometrics_available: false,
            biometric_verifying: false,
            mode: SidebarMode::Browse,
            active_input: ActiveInput::None,
            needs_focus_on_open: false,
            selected_host_idx: 0,
            collapsed_groups: HashSet::new(),
            passphrase_buf: String::new(),
            search_buf: String::new(),
            host_name_buf: String::new(),
            host_target_buf: String::new(),
            host_group_idx: None,
            group_name_buf: String::new(),
            sync_path_buf,
            status_message: None,
            error_message: None,
        };

        if sidebar.store.is_unlocked() {
            sidebar.start_watcher(cx);
        }

        let probe_task = cx.spawn(async move |weak, cx| {
            let available = cx
                .background_executor()
                .spawn(async { crate::security::biometric_unlock_available() })
                .await;
            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.biometrics_available = available;
                        cx.notify();
                    });
                }
            });
        });
        sidebar._biometric_probe_task = Some(probe_task);

        sidebar
    }

    pub fn is_unlocked(&self) -> bool {
        self.store.is_unlocked()
    }

    /// Lock the encrypted vault, zeroize in-memory key material, and clear pooled SSH sessions.
    pub fn lock_vault(&mut self, cx: &mut Context<Self>) {
        if !self.store.is_unlocked() {
            return;
        }
        self._watcher = None;
        self._watch_task = None;
        self.store.lock(false);
        fjord_ssh::ssh::clear_pooled_sessions();
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::Passphrase;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
    }

    /// Focus the sidebar search box (or vault passphrase box if locked) when opened via `Cmd+B`.
    pub fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.mode = SidebarMode::Browse;
        self.selected_host_idx = 0;
        self.error_message = None;
        self.active_input = if self.store.is_unlocked() {
            ActiveInput::Search
        } else {
            ActiveInput::Passphrase
        };
        self.needs_focus_on_open = true;
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    fn host_matches_query(h: &HostProfile, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        h.name.to_lowercase().contains(query)
            || h.hostname.to_lowercase().contains(query)
            || h.username
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(query)
            || h.tags.iter().any(|t| t.to_lowercase().contains(query))
            || h.notes.to_lowercase().contains(query)
    }

    /// Ordered list of currently visible hosts matching the search query (groups first, then ungrouped).
    fn visible_hosts(&self) -> Vec<HostProfile> {
        if !self.store.is_unlocked() {
            return Vec::new();
        }
        let snap = self.store.snapshot();
        let query = self.search_buf.trim().to_lowercase();
        let mut out = Vec::new();

        for group in &snap.groups {
            let collapsed = self.collapsed_groups.contains(&group.id);
            if collapsed && query.is_empty() {
                continue;
            }
            for h in snap
                .hosts
                .iter()
                .filter(|h| h.group_id == Some(group.id) && Self::host_matches_query(h, &query))
            {
                out.push(h.clone());
            }
        }
        for h in snap
            .hosts
            .iter()
            .filter(|h| h.group_id.is_none() && Self::host_matches_query(h, &query))
        {
            out.push(h.clone());
        }
        out
    }

    pub fn vault_exists(&self) -> bool {
        self.store.exists()
    }

    pub fn vault_dir(&self) -> std::path::PathBuf {
        self.store.root().to_path_buf()
    }

    pub fn can_biometric_unlock(&self) -> bool {
        self.store.exists() && self.config.remember_in_keychain && self.biometrics_available
    }

    pub fn biometric_verifying(&self) -> bool {
        self.biometric_verifying
    }

    pub fn last_error(&self) -> Option<&str> {
        self.error_message.as_deref()
    }

    pub fn sync_config_flags(
        &mut self,
        remember_in_keychain: bool,
        require_biometric_unlock: bool,
        cx: &mut Context<Self>,
    ) {
        self.config.remember_in_keychain = remember_in_keychain;
        self.config.require_biometric_unlock = require_biometric_unlock;
        cx.notify();
    }

    /// Trigger OS-native Touch ID (macOS) / Windows Hello (Windows) verification on a background
    /// thread and unlock the vault from the OS keychain upon success.
    pub fn start_biometric_unlock(&mut self, cx: &mut Context<Self>) {
        if self.store.is_unlocked() || self.biometric_verifying || !self.can_biometric_unlock() {
            return;
        }
        self.biometric_verifying = true;
        self.error_message = None;
        cx.notify();

        let bio_name = crate::security::biometric_unlock_label();
        let reason = "Unlock your Fjord connection vault".to_string();
        let task = cx.spawn(async move |weak, cx| {
            let auth_result = cx
                .background_executor()
                .spawn(async move { crate::security::verify_biometric_owner(&reason) })
                .await;
            cx.update(|cx| {
                let Some(entity) = weak.upgrade() else {
                    return;
                };
                entity.update(cx, |this, cx| {
                    this.biometric_verifying = false;
                    this._biometric_task = None;
                    match auth_result {
                        Ok(()) => match this.store.try_unlock_from_keychain() {
                            Ok(true) => {
                                this.passphrase_buf.zeroize();
                                this.error_message = None;
                                this.status_message = None;
                                this.start_watcher(cx);
                                cx.emit(SidebarEvent::VaultChanged);
                            }
                            Ok(false) => {
                                this.error_message = Some(format!(
                                    "Unlock once with your master passphrase to save the key for {bio_name}."
                                ));
                            }
                            Err(err) => {
                                this.error_message = Some(format!("Keychain error: {err}"));
                            }
                        },
                        Err(err) => {
                            this.error_message = Some(err);
                        }
                    }
                    cx.notify();
                });
            });
        });
        self._biometric_task = Some(task);
    }

    pub fn unlock_with_passphrase(
        &mut self,
        passphrase: &str,
        remember_in_keychain: bool,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        self.store
            .unlock_with_passphrase(passphrase, remember_in_keychain)
            .map_err(|e| e.to_string())?;
        self.config.remember_in_keychain = remember_in_keychain;
        let _ = self.config.save();
        self.start_watcher(cx);
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn create_with_passphrase(
        &mut self,
        passphrase: &str,
        remember_in_keychain: bool,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        self.store
            .initialize(passphrase, remember_in_keychain)
            .map_err(|e| e.to_string())?;
        self.config.remember_in_keychain = remember_in_keychain;
        self.config.onboarding_completed = true;
        let _ = self.config.save();
        self.start_watcher(cx);
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn delete_host(&mut self, id: Uuid, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.delete_host(id).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn delete_group(&mut self, id: Uuid, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.delete_group(id).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    /// Scrub any partially typed master passphrase from heap memory when hiding or reloading the sidebar.
    pub fn clear_sensitive_inputs(&mut self) {
        self.passphrase_buf.zeroize();
    }

    pub fn reload_from_config(&mut self, config: LocalAppConfig, cx: &mut Context<Self>) {
        self.clear_sensitive_inputs();
        self._watcher = None;
        self._watch_task = None;
        self.sync_path_buf = config.vault_dir.to_string_lossy().into_owned();
        self.store = VaultStore::open(&config.vault_dir);
        if config.remember_in_keychain && !config.require_biometric_unlock && self.store.exists() {
            let _ = self.store.try_unlock_from_keychain();
        }
        if self.store.is_unlocked() {
            self.start_watcher(cx);
        }
        self.config = config;
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::None;
        self.error_message = None;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
    }

    pub fn save_vault_settings(
        &mut self,
        settings: fjord_vault::VaultSettings,
        cx: &mut Context<Self>,
    ) {
        if self.store.is_unlocked() {
            let _ = self.store.save_settings(settings);
            cx.notify();
        }
    }

    pub fn snapshot(&self) -> &VaultSnapshot {
        self.store.snapshot()
    }

    pub fn save_host(&mut self, host: HostProfile, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.save_host(host).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn save_group(&mut self, group: HostGroup, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.save_group(group).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn save_snippet(&mut self, snippet: Snippet, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.save_snippet(snippet).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn delete_snippet(&mut self, id: Uuid, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.delete_snippet(id).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn save_forward(
        &mut self,
        rule: PortForwardRule,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        self.store.save_forward(rule).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn delete_forward(&mut self, id: Uuid, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.delete_forward(id).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    fn start_watcher(&mut self, cx: &mut Context<Self>) {
        self._watcher = None;
        self._watch_task = None;

        let (tx, rx) = async_channel::bounded::<()>(16);
        match self.store.watch(move || {
            let _ = tx.try_send(());
        }) {
            Ok(watcher) => {
                self._watcher = Some(watcher);
                let task = cx.spawn(async move |weak, cx| {
                    while rx.recv().await.is_ok() {
                        // Debounce rapid sync-folder write bursts (e.g. Dropbox/iCloud/OneDrive).
                        cx.background_executor()
                            .timer(Duration::from_millis(250))
                            .await;
                        while rx.try_recv().is_ok() {}

                        let alive = cx.update(|cx| {
                            let Some(entity) = weak.upgrade() else {
                                return false;
                            };
                            entity.update(cx, |this, cx| {
                                if this.store.is_unlocked() {
                                    if let Err(err) = this.store.reload() {
                                        warn!("vault sync reload failed: {err}");
                                    } else {
                                        cx.emit(SidebarEvent::VaultChanged);
                                        cx.notify();
                                    }
                                }
                            });
                            true
                        });
                        if !alive {
                            break;
                        }
                    }
                });
                self._watch_task = Some(task);
            }
            Err(err) => {
                warn!("could not watch vault directory: {err}");
            }
        }
    }

    fn active_buffer_mut(&mut self) -> Option<&mut String> {
        match self.active_input {
            ActiveInput::None => None,
            ActiveInput::Passphrase => Some(&mut self.passphrase_buf),
            ActiveInput::Search => Some(&mut self.search_buf),
            ActiveInput::HostName => Some(&mut self.host_name_buf),
            ActiveInput::HostTarget => Some(&mut self.host_target_buf),
            ActiveInput::GroupName => Some(&mut self.group_name_buf),
            ActiveInput::SyncPath => Some(&mut self.sync_path_buf),
        }
    }

    fn submit_unlock_or_init(&mut self, cx: &mut Context<Self>) {
        let pass = Zeroizing::new(std::mem::take(&mut self.passphrase_buf));
        let remember = self.config.remember_in_keychain;

        let result = if self.store.exists() {
            self.store.unlock_with_passphrase(&pass, remember)
        } else {
            self.store.initialize(&pass, remember)
        };
        drop(pass);

        match result {
            Ok(()) => {
                self.error_message = None;
                self.status_message = Some("Vault unlocked".to_string());
                self.active_input = ActiveInput::None;
                self.start_watcher(cx);
                cx.emit(SidebarEvent::VaultChanged);
                cx.notify();
            }
            Err(err) => {
                self.error_message = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn submit_add_host(&mut self, cx: &mut Context<Self>) {
        let target = match SshConfig::parse_target(&self.host_target_buf) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.error_message = Some(err);
                cx.notify();
                return;
            }
        };

        let name = if self.host_name_buf.trim().is_empty() {
            target.host.clone()
        } else {
            self.host_name_buf.trim().to_string()
        };

        let group_id = self
            .host_group_idx
            .and_then(|idx| self.store.snapshot().groups.get(idx))
            .map(|g| g.id);

        let profile = HostProfile::new(
            name,
            target.host,
            target.port,
            Some(target.username),
            group_id,
        );

        match self.store.save_host(profile) {
            Ok(()) => {
                self.host_name_buf.clear();
                self.host_target_buf.clear();
                self.host_group_idx = None;
                self.mode = SidebarMode::Browse;
                self.active_input = ActiveInput::None;
                self.error_message = None;
                cx.emit(SidebarEvent::VaultChanged);
                cx.notify();
            }
            Err(err) => {
                self.error_message = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn submit_add_group(&mut self, cx: &mut Context<Self>) {
        let name = self.group_name_buf.trim().to_string();
        if name.is_empty() {
            self.error_message = Some("Enter a group name".to_string());
            cx.notify();
            return;
        }
        let group = HostGroup::new(name, None);
        match self.store.save_group(group) {
            Ok(()) => {
                self.group_name_buf.clear();
                self.mode = SidebarMode::Browse;
                self.active_input = ActiveInput::None;
                self.error_message = None;
                cx.emit(SidebarEvent::VaultChanged);
                cx.notify();
            }
            Err(err) => {
                self.error_message = Some(err.to_string());
                cx.notify();
            }
        }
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
                            this.sync_path_buf = chosen.to_string_lossy().into_owned();
                            this.submit_sync_folder(cx);
                        });
                    }
                });
            }
        });
        self._browse_task = Some(task);
    }

    fn submit_sync_folder(&mut self, cx: &mut Context<Self>) {
        let expanded = expand_user_path(&self.sync_path_buf);
        if expanded.as_os_str().is_empty() {
            self.error_message = Some("Enter a folder path".to_string());
            cx.notify();
            return;
        }

        self.config.vault_dir = expanded.clone();
        if let Err(err) = self.config.save() {
            self.error_message = Some(format!("Failed to save config: {err}"));
            cx.notify();
            return;
        }

        self._watcher = None;
        self._watch_task = None;
        self.store = VaultStore::open(&expanded);
        if self.config.remember_in_keychain
            && !self.config.require_biometric_unlock
            && self.store.exists()
        {
            let _ = self.store.try_unlock_from_keychain();
        }
        if self.store.is_unlocked() {
            self.start_watcher(cx);
        }

        self.sync_path_buf = expanded.to_string_lossy().into_owned();
        self.mode = SidebarMode::Browse;
        self.active_input = if self.store.is_unlocked() {
            ActiveInput::None
        } else {
            ActiveInput::Passphrase
        };
        self.error_message = None;
        self.status_message = Some("Sync folder updated".to_string());
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        // Allow arrow-key host navigation and Enter-to-connect in Browse mode (both while
        // typing in Search and when the sidebar itself has focus).
        if self.store.is_unlocked()
            && self.mode == SidebarMode::Browse
            && matches!(self.active_input, ActiveInput::Search | ActiveInput::None)
        {
            match key {
                "down" => {
                    let hosts = self.visible_hosts();
                    if !hosts.is_empty() {
                        self.selected_host_idx = (self.selected_host_idx + 1) % hosts.len();
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                "up" => {
                    let hosts = self.visible_hosts();
                    if !hosts.is_empty() {
                        self.selected_host_idx = if self.selected_host_idx == 0 {
                            hosts.len() - 1
                        } else {
                            self.selected_host_idx - 1
                        };
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                "enter" => {
                    let hosts = self.visible_hosts();
                    if let Some(host) = hosts.get(self.selected_host_idx).cloned() {
                        self.active_input = ActiveInput::None;
                        cx.emit(SidebarEvent::ConnectHost(host));
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                _ => {}
            }
        }

        if self.active_input == ActiveInput::None {
            return;
        }

        match key {
            "escape" => {
                self.passphrase_buf.zeroize();
                self.mode = SidebarMode::Browse;
                self.active_input = ActiveInput::None;
                self.error_message = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "enter" => {
                match self.active_input {
                    ActiveInput::Passphrase => self.submit_unlock_or_init(cx),
                    ActiveInput::HostName | ActiveInput::HostTarget => self.submit_add_host(cx),
                    ActiveInput::GroupName => self.submit_add_group(cx),
                    ActiveInput::SyncPath => self.submit_sync_folder(cx),
                    ActiveInput::Search | ActiveInput::None => {}
                }
                cx.stop_propagation();
                return;
            }
            "tab" => {
                if self.mode == SidebarMode::AddHost {
                    self.active_input = match self.active_input {
                        ActiveInput::HostName => ActiveInput::HostTarget,
                        _ => ActiveInput::HostName,
                    };
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
            }
            "backspace" => {
                let is_search = self.active_input == ActiveInput::Search;
                if let Some(buf) = self.active_buffer_mut() {
                    if mods.platform || mods.control {
                        buf.zeroize();
                    } else {
                        buf.pop();
                    }
                    if is_search {
                        self.selected_host_idx = 0;
                    }
                    self.error_message = None;
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
            }
            _ => {}
        }

        let is_paste = key == "v"
            && ((cfg!(target_os = "macos") && mods.platform)
                || (!cfg!(target_os = "macos") && mods.control));
        if is_paste {
            if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                let single_line = text.replace(['\r', '\n'], "");
                let is_search = self.active_input == ActiveInput::Search;
                if let Some(buf) = self.active_buffer_mut() {
                    buf.push_str(&single_line);
                    if is_search {
                        self.selected_host_idx = 0;
                    }
                    self.error_message = None;
                    cx.notify();
                }
            }
            cx.stop_propagation();
            return;
        }

        if mods.platform || mods.control {
            return;
        }

        let is_search = self.active_input == ActiveInput::Search;
        if let Some(ch) = event.keystroke.key_char.as_deref()
            && !ch.is_empty() && !ch.chars().all(|c| c.is_control())
                && let Some(buf) = self.active_buffer_mut() {
                    buf.push_str(ch);
                    if is_search {
                        self.selected_host_idx = 0;
                    }
                    self.error_message = None;
                    cx.notify();
                    cx.stop_propagation();
                }
    }

    fn render_input_box(
        &self,
        id: &'static str,
        value: &str,
        placeholder: &'static str,
        masked: bool,
        input_kind: ActiveInput,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme.clone();
        let focused = self.active_input == input_kind;
        let empty = value.is_empty();
        let display: SharedString = if empty {
            placeholder.into()
        } else if masked {
            "•".repeat(value.chars().count()).into()
        } else {
            value.to_string().into()
        };

        div()
            .id(id)
            .relative()
            .flex()
            .items_center()
            .h(px(30.0))
            .px(px(8.0))
            .rounded(px(6.0))
            .bg(theme.chrome_bg)
            .border_1()
            .border_color(if focused {
                theme.accent
            } else {
                theme.tab_border
            })
            .text_size(px(12.0))
            .overflow_hidden()
            .whitespace_nowrap()
            .cursor_text()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.active_input = input_kind;
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .when(focused && empty, |el| {
                el.child(
                    div()
                        .absolute()
                        .left(px(6.5))
                        .top(px(7.5))
                        .w(px(1.5))
                        .h(px(13.0))
                        .bg(theme.accent),
                )
            })
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(if empty {
                        theme.text_muted
                    } else {
                        theme.text_primary
                    })
                    .child(display),
            )
            .when(focused && !empty, |el| {
                el.child(div().flex_none().w(px(1.5)).h(px(13.0)).ml(px(1.0)).bg(theme.accent))
            })
    }

    fn render_locked_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let exists = self.store.exists();
        let heading = if exists {
            "Unlock Encrypted Vault"
        } else {
            "Create Encrypted Vault"
        };
        let btn_label = if exists { "Unlock" } else { "Create Vault" };
        let keychain_label = if cfg!(target_os = "macos") {
            "Remember key in Keychain"
        } else if cfg!(target_os = "windows") {
            "Remember in Credential Manager"
        } else {
            "Remember key in OS Keyring"
        };
        let remember = self.config.remember_in_keychain;

        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(12.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(theme.text_primary)
                    .child(heading),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_muted)
                    .child(
                        "End-to-end encrypted with Argon2id + XChaCha20-Poly1305. One file per object for conflict-free folder sync.",
                    ),
            )
            .child(self.render_input_box(
                "vault-passphrase-input",
                &self.passphrase_buf,
                "Master passphrase",
                true,
                ActiveInput::Passphrase,
                cx,
            ))
            .child(
                div()
                    .id("vault-remember-toggle")
                    .flex()
                    .items_center()
                    .gap(px(7.0))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.config.remember_in_keychain = !this.config.remember_in_keychain;
                            let _ = this.config.save();
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .w(px(13.0))
                            .h(px(13.0))
                            .rounded(px(3.0))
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
                            .text_size(px(9.5))
                            .text_color(gpui::rgb(0x0f1218))
                            .when(remember, |el| el.child("✓")),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child(keychain_label),
                    ),
            )
            .when_some(self.error_message.clone(), |el, err| {
                el.child(
                    div()
                        .text_size(px(11.0))
                        .text_color(gpui::rgb(0xe06c75))
                        .child(err),
                )
            })
            .child(
                div()
                    .id("vault-unlock-submit")
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(30.0))
                    .rounded(px(6.0))
                    .bg(theme.accent)
                    .text_size(px(12.0))
                    .text_color(theme.accent_fg)
                    .cursor_pointer()
                    .hover(|h| h.opacity(0.9))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.submit_unlock_or_init(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(btn_label),
            )
            .when(self.can_biometric_unlock(), |el| {
                let bio_name = crate::security::biometric_unlock_label();
                let verifying = self.biometric_verifying;
                el.child(
                    div()
                        .id("vault-biometric-unlock")
                        .flex()
                        .items_center()
                        .justify_center()
                        .h(px(30.0))
                        .rounded(px(6.0))
                        .bg(theme.pill_tab_active_bg())
                        .border_1()
                        .border_color(theme.pill_tab_active_border())
                        .text_size(px(12.0))
                        .text_color(theme.text_primary)
                        .cursor_pointer()
                        .hover(|h| h.bg(theme.button_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.start_biometric_unlock(cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(if verifying {
                            format!("Verifying {bio_name}…")
                        } else {
                            format!("Unlock with {bio_name}")
                        }),
                )
            })
            .child(
                div()
                    .pt(px(8.0))
                    .border_t_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child("Sync Folder (Dropbox / iCloud / OneDrive)"),
                    )
                    .child(self.render_input_box(
                        "vault-locked-sync-path",
                        &self.sync_path_buf,
                        "~/Dropbox/Fjord",
                        false,
                        ActiveInput::SyncPath,
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("vault-locked-sync-browse")
                                    .flex_1()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(26.0))
                                    .rounded(px(5.0))
                                    .bg(theme.tab_hover_bg)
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
                            )
                            .child(
                                div()
                                    .id("vault-locked-sync-apply")
                                    .flex_1()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(26.0))
                                    .rounded(px(5.0))
                                    .bg(theme.tab_hover_bg)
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
                                            this.submit_sync_folder(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Use Folder"),
                            ),
                    ),
            )
    }

    fn render_host_row(
        &self,
        host: &HostProfile,
        selected: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let host_clone = host.clone();
        let host_id = host.id;
        let name = host.name.clone();
        let target = host.display_target();

        div()
            .id(("host-row", host_id.as_u128() as usize))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(6.0))
            .px(px(8.0))
            .py(px(6.0))
            .rounded(px(6.0))
            .bg(if selected {
                theme.button_hover_bg
            } else {
                gpui::transparent_black()
            })
            .border_1()
            .border_color(if selected {
                theme.accent
            } else {
                gpui::transparent_black()
            })
            .cursor_pointer()
            .hover(|h| h.bg(theme.tab_hover_bg))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_, _, _, cx| {
                    cx.emit(SidebarEvent::ConnectHost(host_clone.clone()));
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .flex_1()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_none()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .bg(theme.accent),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(name),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(target),
                            ),
                    ),
            )
            .child(
                div()
                    .id(("host-del", host_id.as_u128() as usize))
                    .flex_none()
                    .w(px(18.0))
                    .h(px(18.0))
                    .rounded(px(4.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(gpui::rgb(0xe06c75)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            let _ = this.store.delete_host(host_id);
                            cx.emit(SidebarEvent::VaultChanged);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child("×"),
            )
            .into_any_element()
    }

    fn render_unlocked_view(&self, is_focused: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let snap = self.store.snapshot();
        let query = self.search_buf.trim().to_lowercase();
        let visible_hosts = self.visible_hosts();
        let selected_host_id = if (is_focused || self.active_input == ActiveInput::Search)
            && self.mode == SidebarMode::Browse
        {
            let clamped = self
                .selected_host_idx
                .min(visible_hosts.len().saturating_sub(1));
            visible_hosts.get(clamped).map(|h| h.id)
        } else {
            None
        };

        let matches_query = |h: &HostProfile| -> bool { Self::host_matches_query(h, &query) };

        let mut group_sections = Vec::new();
        for group in &snap.groups {
            let group_id = group.id;
            let collapsed = self.collapsed_groups.contains(&group_id);
            let group_hosts: Vec<_> = snap
                .hosts
                .iter()
                .filter(|h| h.group_id == Some(group_id) && matches_query(h))
                .collect();

            if !query.is_empty() && group_hosts.is_empty() {
                continue;
            }

            let chevron = if collapsed { "▸" } else { "▾" };
            let count = group_hosts.len();
            let g_theme = theme.clone();

            let mut section = div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .id(("group-hdr", group_id.as_u128() as usize))
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .hover(|h| h.bg(g_theme.tab_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                if !this.collapsed_groups.remove(&group_id) {
                                    this.collapsed_groups.insert(group_id);
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .text_size(px(11.0))
                                .text_color(g_theme.text_secondary)
                                .child(chevron)
                                .child(group.name.clone())
                                .child(
                                    div()
                                        .text_color(g_theme.text_muted)
                                        .child(format!("({count})")),
                                ),
                        )
                        .child(
                            div()
                                .id(("group-del", group_id.as_u128() as usize))
                                .w(px(16.0))
                                .h(px(16.0))
                                .rounded(px(3.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(11.0))
                                .text_color(g_theme.text_muted)
                                .hover(|h| {
                                    h.bg(g_theme.button_hover_bg)
                                        .text_color(gpui::rgb(0xe06c75))
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        let _ = this.store.delete_group(group_id);
                                        cx.emit(SidebarEvent::VaultChanged);
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("×"),
                        ),
                );

            if !collapsed || !query.is_empty() {
                let mut rows = Vec::with_capacity(group_hosts.len());
                for h in &group_hosts {
                    rows.push(self.render_host_row(h, selected_host_id == Some(h.id), cx));
                }
                section = section.child(div().pl(px(8.0)).flex().flex_col().gap(px(2.0)).children(rows));
            }
            group_sections.push(section);
        }

        let mut ungrouped_rows = Vec::new();
        for h in snap
            .hosts
            .iter()
            .filter(|h| h.group_id.is_none() && matches_query(h))
        {
            ungrouped_rows.push(self.render_host_row(h, selected_host_id == Some(h.id), cx));
        }

        let snippet_rows: Vec<_> = snap
            .snippets
            .iter()
            .filter(|s| {
                query.is_empty()
                    || s.name.to_lowercase().contains(&query)
                    || s.command.to_lowercase().contains(&query)
            })
            .map(|snippet| {
                let s_clone = snippet.clone();
                let s_id = snippet.id;
                let s_theme = theme.clone();
                div()
                    .id(("snippet-row", s_id.as_u128() as usize))
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(5.0))
                    .cursor_pointer()
                    .hover(|h| h.bg(s_theme.tab_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |_, _, _, cx| {
                            cx.emit(SidebarEvent::RunSnippet(s_clone.clone()));
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(s_theme.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(snippet.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(10.0))
                                    .text_color(s_theme.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(snippet.command.trim().to_string()),
                            ),
                    )
            })
            .collect();

        let selected_group_label: String = self
            .host_group_idx
            .and_then(|idx| snap.groups.get(idx))
            .map(|g| format!("Group: {}", g.name))
            .unwrap_or_else(|| "Group: None (click to cycle)".to_string());

        let total_hosts = snap.hosts.len();
        let sync_folder_short = self
            .store
            .root()
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault")
            .to_string();

        div()
            .flex()
            .flex_col()
            .size_full()
            // Top toolbar
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .border_b_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child("VAULT"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(self.toolbar_pill("+ Host", SidebarMode::AddHost, ActiveInput::HostName, cx))
                            .child(self.toolbar_pill("+ Group", SidebarMode::AddGroup, ActiveInput::GroupName, cx))
                            .child(self.toolbar_pill("Sync", SidebarMode::SyncFolder, ActiveInput::SyncPath, cx))
                            .child(
                                div()
                                    .id("vault-lock-btn")
                                    .px(px(6.0))
                                    .py(px(2.0))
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
                                        cx.listener(|this, _, _, cx| {
                                            this.lock_vault(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Lock"),
                            ),
                    ),
            )
            // Inline form drawer when adding host / group / sync folder
            .when(self.mode == SidebarMode::AddHost, |el| {
                el.child(
                    div()
                        .p(px(10.0))
                        .border_b_1()
                        .border_color(theme.chrome_border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(self.render_input_box(
                            "add-host-name",
                            &self.host_name_buf,
                            "Display name (e.g. Prod API)",
                            false,
                            ActiveInput::HostName,
                            cx,
                        ))
                        .child(self.render_input_box(
                            "add-host-target",
                            &self.host_target_buf,
                            "user@hostname[:port]",
                            false,
                            ActiveInput::HostTarget,
                            cx,
                        ))
                        .when(!snap.groups.is_empty(), |box_el| {
                            box_el.child(
                                div()
                                    .id("cycle-host-group")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(11.0))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let len = this.store.snapshot().groups.len();
                                            this.host_group_idx = match this.host_group_idx {
                                                None if len > 0 => Some(0),
                                                Some(i) if i + 1 < len => Some(i + 1),
                                                _ => None,
                                            };
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(selected_group_label.clone()),
                            )
                        })
                        .when_some(self.error_message.clone(), |box_el, err| {
                            box_el.child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(gpui::rgb(0xe06c75))
                                    .child(err),
                            )
                        })
                        .child(
                            div()
                                .id("save-host-btn")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(26.0))
                                .rounded(px(5.0))
                                .bg(theme.accent)
                                .text_size(px(11.5))
                                .text_color(gpui::rgb(0x0f1218))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.submit_add_host(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Save Host"),
                        ),
                )
            })
            .when(self.mode == SidebarMode::AddGroup, |el| {
                el.child(
                    div()
                        .p(px(10.0))
                        .border_b_1()
                        .border_color(theme.chrome_border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(self.render_input_box(
                            "add-group-name",
                            &self.group_name_buf,
                            "Group name (e.g. Production)",
                            false,
                            ActiveInput::GroupName,
                            cx,
                        ))
                        .when_some(self.error_message.clone(), |box_el, err| {
                            box_el.child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(gpui::rgb(0xe06c75))
                                    .child(err),
                            )
                        })
                        .child(
                            div()
                                .id("save-group-btn")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(26.0))
                                .rounded(px(5.0))
                                .bg(theme.accent)
                                .text_size(px(11.5))
                                .text_color(gpui::rgb(0x0f1218))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.submit_add_group(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Create Group"),
                        ),
                )
            })
            .when(self.mode == SidebarMode::SyncFolder, |el| {
                el.child(
                    div()
                        .p(px(10.0))
                        .border_b_1()
                        .border_color(theme.chrome_border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .child("Vault Sync Folder"),
                        )
                        .child(self.render_input_box(
                            "sync-folder-input",
                            &self.sync_path_buf,
                            "~/Dropbox/Fjord",
                            false,
                            ActiveInput::SyncPath,
                            cx,
                        ))
                        .when_some(self.error_message.clone(), |box_el, err| {
                            box_el.child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(gpui::rgb(0xe06c75))
                                    .child(err),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("browse-sync-folder-btn")
                                        .flex_1()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .h(px(26.0))
                                        .rounded(px(5.0))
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
                                )
                                .child(
                                    div()
                                        .id("apply-sync-folder-btn")
                                        .flex_1()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .h(px(26.0))
                                        .rounded(px(5.0))
                                        .bg(theme.accent)
                                        .text_size(px(11.5))
                                        .text_color(gpui::rgb(0x0f1218))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_sync_folder(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Switch"),
                                ),
                        ),
                )
            })
            // Search filter
            .child(
                div()
                    .px(px(10.0))
                    .py(px(8.0))
                    .child(self.render_input_box(
                        "sidebar-search-input",
                        &self.search_buf,
                        "Filter hosts & snippets...",
                        false,
                        ActiveInput::Search,
                        cx,
                    )),
            )
            // Scrollable host/group list
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .px(px(6.0))
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .children(group_sections)
                    .when(!ungrouped_rows.is_empty(), |el| {
                        el.child(div().flex().flex_col().gap(px(2.0)).children(ungrouped_rows))
                    })
                    .when(total_hosts == 0, |el| {
                        el.child(
                            div()
                                .px(px(8.0))
                                .py(px(12.0))
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .child("No saved hosts yet. Click + Host or import ~/.ssh/config via Command Palette."),
                        )
                    })
                    .when(!snippet_rows.is_empty(), |el| {
                        el.child(
                            div()
                                .pt(px(8.0))
                                .border_t_1()
                                .border_color(theme.chrome_border)
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .px(px(6.0))
                                        .pb(px(2.0))
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child("SNIPPETS"),
                                )
                                .children(snippet_rows),
                        )
                    }),
            )
            // Bottom sync status bar
            .child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .border_t_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(10.5))
                    .text_color(theme.text_muted)
                    .child(format!("Synced: {sync_folder_short}"))
                    .child(format!("{total_hosts} hosts")),
            )
    }

    fn toolbar_pill(
        &self,
        label: &'static str,
        target_mode: SidebarMode,
        focus_input: ActiveInput,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let active = self.mode == target_mode;
        div()
            .id(label)
            .px(px(6.0))
            .py(px(2.0))
            .rounded(px(4.0))
            .bg(if active {
                theme.button_hover_bg
            } else {
                gpui::transparent_black()
            })
            .text_size(px(10.5))
            .text_color(if active {
                theme.text_primary
            } else {
                theme.text_secondary
            })
            .cursor_pointer()
            .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    if this.mode == target_mode {
                        this.mode = SidebarMode::Browse;
                        this.active_input = ActiveInput::None;
                    } else {
                        this.mode = target_mode;
                        this.active_input = focus_input;
                        this.focus_handle.focus(window, cx);
                    }
                    this.error_message = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(label)
            .into_any_element()
    }
}

impl Render for VaultSidebar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_focus_on_open {
            self.needs_focus_on_open = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let unlocked = self.store.is_unlocked();
        let is_focused = self.focus_handle.is_focused(window);

        div()
            .id("vault-sidebar")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .flex_none()
            .w(px(260.0))
            .h_full()
            .bg(theme.chrome_bg)
            .border_r_1()
            .border_color(theme.chrome_border)
            .font_family(self.ui_font_family.clone())
            .when(!unlocked, |el| el.child(self.render_locked_view(cx)))
            .when(unlocked, |el| el.child(self.render_unlocked_view(is_focused, cx)))
    }
}
