//! Collapsible Host Manager & Encrypted Vault sidebar.

use std::collections::HashSet;
use std::time::Duration;

use fjord_ssh::ssh::SshConfig;
use fjord_vault::{
    HostGroup, HostProfile, LocalAppConfig, PortForwardRule, Snippet, SshKeyRecord, VaultSnapshot,
    VaultStore, VaultWatcher,
};
use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    SharedString, Task, Window, div, prelude::*, px,
};
use tracing::{debug, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

/// Events emitted by the sidebar up to `Workspace`.
#[derive(Debug, Clone)]
pub enum SidebarEvent {
    ConnectHost(Box<HostProfile>),
    RunSnippet(Snippet),
    /// Emitted when vault objects (hosts, groups, snippets, forwards, devices) changed
    /// via local CRUD or the background sync-folder watcher.
    VaultChanged,
    /// Emitted when the encrypted vault transitions to unlocked (passphrase, biometrics,
    /// new vault creation, or switching to an auto-unlocked vault directory).
    VaultUnlocked,
    /// Emitted when the vault transitions to locked (explicit lock or header integrity failure),
    /// signalling `Workspace` to coordinate locking across all open windows and SFTP tabs.
    VaultLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarMode {
    Browse,
    AddHost,
    AddGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveInput {
    None,
    Passphrase,
    Search,
    HostName,
    HostTarget,
    GroupName,
}

/// Sidebar view managing encrypted hosts, groups, and sync-folder watching.
pub struct VaultSidebar {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    remember_in_keychain: bool,
    store: VaultStore,
    _watcher: Option<VaultWatcher>,
    _watch_task: Option<Task<()>>,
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
    passphrase_buf: TextFieldState,
    search_buf: TextFieldState,
    host_name_buf: TextFieldState,
    host_target_buf: TextFieldState,
    host_group_idx: Option<usize>,
    group_name_buf: TextFieldState,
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

/// Whether Fjord may silently unlock the encrypted vault from the OS keychain on launch.
///
/// Only allowed when the user explicitly enabled keychain storage AND disabled both biometric
/// verification and Auto-Lock (`vault_auto_lock_mins == 0`). Otherwise, restarting the app would
/// bypass Auto-Lock or a manual lock.
fn should_auto_unlock_on_launch(config: &LocalAppConfig) -> bool {
    config.remember_in_keychain
        && !config.require_biometric_unlock
        && config.vault_auto_lock_mins == 0
}

impl VaultSidebar {
    pub fn new(theme: Theme, ui_font_family: SharedString, cx: &mut Context<Self>) -> Self {
        let config = LocalAppConfig::load();
        let mut store = VaultStore::open(&config.vault_dir);

        if should_auto_unlock_on_launch(&config) && store.exists() {
            match store.try_unlock_from_keychain() {
                Ok(true) => debug!("unlocked vault silently from OS keychain"),
                Ok(false) => {}
                Err(err) => warn!("keychain unlock attempt failed: {err}"),
            }
        }

        let focus_handle = cx.focus_handle();
        let remember_in_keychain = config.remember_in_keychain;
        let mut sidebar = Self {
            theme,
            ui_font_family,
            focus_handle,
            remember_in_keychain,
            store,
            _watcher: None,
            _watch_task: None,
            _biometric_probe_task: None,
            _biometric_task: None,
            biometrics_available: false,
            biometric_verifying: false,
            mode: SidebarMode::Browse,
            active_input: ActiveInput::None,
            needs_focus_on_open: false,
            selected_host_idx: 0,
            collapsed_groups: HashSet::new(),
            passphrase_buf: TextFieldState::new(),
            search_buf: TextFieldState::new(),
            host_name_buf: TextFieldState::new(),
            host_target_buf: TextFieldState::new(),
            host_group_idx: None,
            group_name_buf: TextFieldState::new(),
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

    /// Lock the encrypted vault, zeroize in-memory key material, clear pooled SSH sessions,
    /// and notify `Workspace` to coordinate locking across every open window.
    pub fn lock_vault(&mut self, cx: &mut Context<Self>) {
        if !self.store.is_unlocked() {
            return;
        }
        self.lock_vault_inner(true, cx);
    }

    /// Lock this window's vault instance in response to a sibling window or app-wide lock
    /// (does not re-emit `VaultLocked`, avoiding broadcast recursion).
    pub fn lock_vault_local(&mut self, cx: &mut Context<Self>) {
        if !self.store.is_unlocked() {
            return;
        }
        self.lock_vault_inner(false, cx);
    }

    fn lock_vault_inner(&mut self, broadcast: bool, cx: &mut Context<Self>) {
        self.clear_sensitive_inputs();
        self._watcher = None;
        self._watch_task = None;
        self.store.lock(false);
        fjord_ssh::ssh::clear_pooled_sessions();
        crate::mcp::broker::global_broker().revoke_all("Vault locked");
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::Passphrase;
        if broadcast {
            cx.emit(SidebarEvent::VaultLocked);
        } else {
            cx.emit(SidebarEvent::VaultChanged);
        }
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
        let query = self.search_buf.text().trim().to_lowercase();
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

    pub fn remember_in_keychain(&self) -> bool {
        self.remember_in_keychain
    }

    pub fn can_biometric_unlock(&self) -> bool {
        self.store.exists() && self.remember_in_keychain && self.biometrics_available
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
        cx: &mut Context<Self>,
    ) {
        let was_remember = self.remember_in_keychain;
        self.remember_in_keychain = remember_in_keychain;
        if !remember_in_keychain {
            self.store.forget_keychain_key();
        } else if !was_remember && self.store.is_unlocked() {
            self.store.remember_keychain_key();
        }
        cx.notify();
    }

    /// Adopt an already-unlocked `VaultStore` (e.g. handed off from the first-run Setup screen)
    /// so the user doesn't immediately face a lock prompt right after creating/unlocking their vault.
    pub fn adopt_unlocked_store(
        &mut self,
        store: VaultStore,
        remember_in_keychain: bool,
        cx: &mut Context<Self>,
    ) {
        self.clear_sensitive_inputs();
        self._watcher = None;
        self._watch_task = None;
        self.store = store;
        self.remember_in_keychain = remember_in_keychain;
        if !remember_in_keychain {
            self.store.forget_keychain_key();
        }
        if self.store.is_unlocked() {
            self.start_watcher(cx);
        }
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::None;
        self.error_message = None;
        if self.store.is_unlocked() {
            cx.emit(SidebarEvent::VaultUnlocked);
        } else {
            cx.emit(SidebarEvent::VaultChanged);
        }
        cx.notify();
    }

    /// Persist a targeted machine-local config mutation (`config.json` only).
    fn persist_local_config(&mut self, mutate: impl Fn(&mut LocalAppConfig)) {
        let mut on_disk = LocalAppConfig::load();
        mutate(&mut on_disk);
        let _ = on_disk.save_local();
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
            #[cfg(target_os = "macos")]
            let auth_result = {
                // Yield one tick so AppKit finishes delivering the click's mouseUp before
                // LocalAuthentication presents its system dialog (prevents Fjord from reclaiming
                // focus from the macOS password sheet in clamshell mode).
                cx.background_executor()
                    .timer(Duration::from_millis(30))
                    .await;
                match crate::security::start_macos_biometric_owner(&reason) {
                    Ok((_session, rx)) => rx
                        .recv()
                        .await
                        .unwrap_or_else(|_| Err("Touch ID authentication canceled.".to_string())),
                    Err(err) => Err(err),
                }
            };
            #[cfg(not(target_os = "macos"))]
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
                                cx.emit(SidebarEvent::VaultUnlocked);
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
        self.remember_in_keychain = remember_in_keychain;
        self.persist_local_config(|cfg| {
            cfg.remember_in_keychain = remember_in_keychain;
        });
        self.start_watcher(cx);
        cx.emit(SidebarEvent::VaultUnlocked);
        cx.notify();
        Ok(())
    }

    /// Atomically switch to `dir` and unlock an existing vault (or initialize a new one) with
    /// `passphrase`. On authentication failure the previous vault remains untouched.
    pub fn switch_and_unlock_vault(
        &mut self,
        dir: std::path::PathBuf,
        passphrase: &str,
        remember_in_keychain: bool,
        require_biometric_unlock: bool,
        cx: &mut Context<Self>,
    ) -> Result<bool, String> {
        let mut next_store = VaultStore::open(&dir);
        let existed = next_store.exists();
        if existed {
            next_store
                .unlock_with_passphrase(passphrase, remember_in_keychain)
                .map_err(|e| e.to_string())?;
        } else {
            next_store
                .initialize(passphrase, remember_in_keychain)
                .map_err(|e| e.to_string())?;
        }
        self.clear_sensitive_inputs();
        self._watcher = None;
        self._watch_task = None;
        self.store = next_store;
        self.remember_in_keychain = remember_in_keychain;
        self.persist_local_config(|cfg| {
            cfg.vault_dir = dir.clone();
            cfg.remember_in_keychain = remember_in_keychain;
            cfg.require_biometric_unlock = require_biometric_unlock;
            cfg.onboarding_completed = true;
        });
        self.start_watcher(cx);
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::None;
        self.error_message = None;
        cx.emit(SidebarEvent::VaultUnlocked);
        cx.notify();
        Ok(existed)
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
        self.remember_in_keychain = remember_in_keychain;
        self.persist_local_config(|cfg| {
            cfg.remember_in_keychain = remember_in_keychain;
            cfg.onboarding_completed = true;
        });
        self.start_watcher(cx);
        cx.emit(SidebarEvent::VaultUnlocked);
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
        self.store = VaultStore::open(&config.vault_dir);
        if should_auto_unlock_on_launch(&config) && self.store.exists() {
            let _ = self.store.try_unlock_from_keychain();
        }
        if self.store.is_unlocked() {
            self.start_watcher(cx);
        }
        self.remember_in_keychain = config.remember_in_keychain;
        self.mode = SidebarMode::Browse;
        self.active_input = ActiveInput::None;
        self.error_message = None;
        if self.store.is_unlocked() {
            cx.emit(SidebarEvent::VaultUnlocked);
        } else {
            cx.emit(SidebarEvent::VaultChanged);
        }
        cx.notify();
    }

    pub fn save_device_profile(
        &mut self,
        profile: fjord_vault::DeviceProfile,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.store.is_unlocked() && self.store.save_device_profile(profile).is_ok() {
            cx.notify();
            return true;
        }
        false
    }

    pub fn delete_device_profile(&mut self, id: Uuid, cx: &mut Context<Self>) -> bool {
        if self.store.is_unlocked() && self.store.delete_device_profile(id).is_ok() {
            cx.emit(SidebarEvent::VaultChanged);
            cx.notify();
            return true;
        }
        false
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

    pub fn save_ssh_key(&mut self, key: SshKeyRecord, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.save_ssh_key(key).map_err(|e| e.to_string())?;
        cx.emit(SidebarEvent::VaultChanged);
        cx.notify();
        Ok(())
    }

    pub fn delete_ssh_key(&mut self, id: Uuid, cx: &mut Context<Self>) -> Result<(), String> {
        self.store.delete_ssh_key(id).map_err(|e| e.to_string())?;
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
                                        if !this.store.is_unlocked() {
                                            this._watcher = None;
                                            this._watch_task = None;
                                            this.error_message = Some(
                                                "Vault locked: vault.meta.json changed or failed verification."
                                                    .to_string(),
                                            );
                                            fjord_ssh::ssh::clear_pooled_sessions();
                                            cx.emit(SidebarEvent::VaultLocked);
                                            cx.notify();
                                        }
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

    fn active_field_state(&self) -> Option<(&TextFieldState, bool)> {
        match self.active_input {
            ActiveInput::None => None,
            ActiveInput::Passphrase => Some((&self.passphrase_buf, true)),
            ActiveInput::Search => Some((&self.search_buf, false)),
            ActiveInput::HostName => Some((&self.host_name_buf, false)),
            ActiveInput::HostTarget => Some((&self.host_target_buf, false)),
            ActiveInput::GroupName => Some((&self.group_name_buf, false)),
        }
    }

    fn submit_unlock_or_init(&mut self, cx: &mut Context<Self>) {
        let pass = Zeroizing::new(self.passphrase_buf.take_text());
        let remember = self.remember_in_keychain;
        let existed = self.store.exists();

        let result = if existed {
            self.store.unlock_with_passphrase(&pass, remember)
        } else {
            self.store.initialize(&pass, remember)
        };
        drop(pass);

        match result {
            Ok(()) => {
                self.persist_local_config(|cfg| {
                    cfg.remember_in_keychain = remember;
                    if !existed {
                        cfg.onboarding_completed = true;
                    }
                });
                self.error_message = None;
                self.status_message = Some("Vault unlocked".to_string());
                self.active_input = ActiveInput::None;
                self.start_watcher(cx);
                cx.emit(SidebarEvent::VaultUnlocked);
                cx.notify();
            }
            Err(err) => {
                self.error_message = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn submit_add_host(&mut self, cx: &mut Context<Self>) {
        let target = match SshConfig::parse_target(&self.host_target_buf.text()) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.error_message = Some(err);
                cx.notify();
                return;
            }
        };

        let host_name_raw = self.host_name_buf.text();
        let name = if host_name_raw.trim().is_empty() {
            target.host.clone()
        } else {
            host_name_raw.trim().to_string()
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
        let name = self.group_name_buf.text().trim().to_string();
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

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();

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
                        cx.emit(SidebarEvent::ConnectHost(Box::new(host)));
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
                    ActiveInput::Search | ActiveInput::None => {}
                }
                cx.stop_propagation();
                return;
            }
            "tab" if self.mode == SidebarMode::AddHost => {
                self.active_input = match self.active_input {
                    ActiveInput::HostName => ActiveInput::HostTarget,
                    _ => ActiveInput::HostName,
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        let is_search = self.active_input == ActiveInput::Search;
        if let Some((field, masked)) = self.active_field_state() {
            let field = field.clone();
            let outcome = field.handle_key_down(event, masked, cx);
            if outcome.handled {
                if outcome.text_changed {
                    if is_search {
                        self.selected_host_idx = 0;
                    }
                    self.error_message = None;
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }

    fn render_input_box(
        &self,
        id: &'static str,
        field_state: &TextFieldState,
        placeholder: &'static str,
        masked: bool,
        input_kind: ActiveInput,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = &self.theme;
        let focused = self.active_input == input_kind;
        let weak = cx.entity().downgrade();
        render_text_field(
            id,
            field_state,
            placeholder,
            focused,
            TextFieldStyle {
                font_family: self.ui_font_family.clone(),
                font_size: px(12.0),
                height: px(30.0),
                padding_x: px(8.0),
                radius: px(6.0),
                bg: theme.chrome_bg,
                border: theme.tab_border,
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
                        this.active_input = input_kind;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    });
                }
            },
        )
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
        let remember = self.remember_in_keychain;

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
                            let next = !this.remember_in_keychain;
                            this.remember_in_keychain = next;
                            if !next {
                                this.store.forget_keychain_key();
                            } else if this.store.is_unlocked() {
                                this.store.remember_keychain_key();
                            }
                            this.persist_local_config(|cfg| {
                                cfg.remember_in_keychain = next;
                            });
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
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_biometric_unlock(cx);
                            cx.stop_propagation();
                        }))
                        .child(if verifying {
                            format!("Verifying {bio_name}…")
                        } else {
                            format!("Unlock with {bio_name}")
                        }),
                )
            })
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
                    cx.emit(SidebarEvent::ConnectHost(Box::new(host_clone.clone())));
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
        let query = self.search_buf.text().trim().to_lowercase();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_lock_prevents_silent_keychain_unlock_on_restart() {
        let mut cfg = LocalAppConfig {
            remember_in_keychain: true,
            require_biometric_unlock: false,
            vault_auto_lock_mins: 30,
            ..LocalAppConfig::default()
        };
        assert!(
            !should_auto_unlock_on_launch(&cfg),
            "restarting the app must not bypass Auto-Lock"
        );

        cfg.vault_auto_lock_mins = 0;
        assert!(
            should_auto_unlock_on_launch(&cfg),
            "silent unlock allowed only when Auto-Lock is Off and biometrics are not required"
        );

        cfg.require_biometric_unlock = true;
        assert!(!should_auto_unlock_on_launch(&cfg));

        cfg.require_biometric_unlock = false;
        cfg.remember_in_keychain = false;
        assert!(!should_auto_unlock_on_launch(&cfg));
    }
}
