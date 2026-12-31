//! Window geometry persistence, session restoration, 3-layer vault sync, and live config application.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use super::*;

static GLOBAL_ACTIVITY_EPOCH: OnceLock<Instant> = OnceLock::new();
static GLOBAL_LAST_ACTIVITY_MONO_SECS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_LAST_ACTIVITY_WALL_MS: AtomicU64 = AtomicU64::new(0);

fn mono_secs_since_epoch() -> u64 {
    GLOBAL_ACTIVITY_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs()
}

fn wall_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn record_global_activity() {
    GLOBAL_LAST_ACTIVITY_MONO_SECS.store(mono_secs_since_epoch(), Ordering::Relaxed);
    GLOBAL_LAST_ACTIVITY_WALL_MS.store(wall_millis_now(), Ordering::Relaxed);
}

fn global_activity_expired(timeout: Duration) -> (bool, bool) {
    let mono_now = mono_secs_since_epoch();
    let last_mono = GLOBAL_LAST_ACTIVITY_MONO_SECS.load(Ordering::Relaxed);
    let mono_expired = mono_now.saturating_sub(last_mono) >= timeout.as_secs();

    let wall_now = wall_millis_now();
    let last_wall = GLOBAL_LAST_ACTIVITY_WALL_MS.load(Ordering::Relaxed);
    let timeout_ms = timeout.as_millis() as u64;
    let wall_expired = last_wall > 0 && wall_now.saturating_sub(last_wall) >= timeout_ms;
    (mono_expired, wall_expired)
}

impl Workspace {
    pub(super) fn record_window_bounds(&mut self, window: &Window, cx: &App) {
        let wb = window.window_bounds();
        if window_bounds_are_sane(wb) {
            self.last_valid_window_bounds = Some(wb);
        }
        if let Some(uuid) = window
            .display(cx)
            .and_then(|d| d.uuid().ok())
            .map(|u| u.to_string())
        {
            self.last_display_uuid = Some(uuid);
        }
    }

    pub(super) fn capture_window_state(&self, window: &Window, cx: &App) -> Option<SavedWindowState> {
        let current = window.window_bounds();
        let bounds = if window_bounds_are_sane(current) {
            current
        } else {
            self.last_valid_window_bounds?
        };
        let display_uuid = window
            .display(cx)
            .and_then(|d| d.uuid().ok())
            .map(|u| u.to_string())
            .or_else(|| self.last_display_uuid.clone());

        let mut saved_tabs = Vec::new();
        let mut saved_active_tab = 0usize;
        let saved_sidebar_open = self.config.restore_session_on_startup && self.sidebar_open;

        if self.config.restore_session_on_startup {
            for (idx, tab) in self.tabs.iter().enumerate() {
                if tab.is_special() {
                    continue;
                }
                let Some(root) = tab.root.as_ref() else {
                    continue;
                };
                let mut leaf_counter = 0usize;
                let mut active_leaf_idx = None;
                let mut zoomed_leaf_idx = None;
                let Some(saved_root) = capture_pane_node(
                    root,
                    tab.active_pane,
                    tab.zoomed_pane,
                    &mut leaf_counter,
                    &mut active_leaf_idx,
                    &mut zoomed_leaf_idx,
                    cx,
                ) else {
                    continue;
                };
                if idx == self.active_tab {
                    saved_active_tab = saved_tabs.len();
                }
                saved_tabs.push(SavedTab {
                    custom_title: tab.custom_title.clone(),
                    color_tag: tab.color_tag.clone(),
                    active_pane_index: active_leaf_idx.unwrap_or(0),
                    zoomed_pane_index: if saved_root.pane_count() > 1 {
                        zoomed_leaf_idx
                    } else {
                        None
                    },
                    root: saved_root,
                });
            }
        }

        Some(SavedWindowState::from_window_bounds(
            display_uuid,
            bounds,
            saved_sidebar_open,
            saved_active_tab,
            saved_tabs,
        ))
    }

    pub(super) fn backup_device_profile(&mut self, force: bool, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            return;
        }
        if !force
            && self
                .last_device_backup_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        let window_state_json = serialize_live_app_state_json();
        let profile = DeviceProfile {
            id: self.config.device_id,
            name: self.config.device_name.clone(),
            os: current_os_id().to_string(),
            window_state_json,
            updated_at: 0,
            deleted: false,
        };
        let saved = self
            .sidebar
            .update(cx, |sb, cx| sb.save_device_profile(profile, cx));
        if saved {
            self.last_device_backup_at = Some(Instant::now());
        }
    }

    pub(super) fn persist_live_window_state(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self._save_state_task = None;
        self.record_window_bounds(window, cx);
        if let Some(state) = self.capture_window_state(window, cx) {
            record_live_window(self.window_id, state);
            self.backup_device_profile(false, cx);
        }
    }

    pub(super) fn persist_closing_window_state(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self._save_state_task = None;
        self.record_window_bounds(window, cx);
        let final_state = self.capture_window_state(window, cx);
        record_window_closing(self.window_id, final_state);
        self.backup_device_profile(true, cx);
    }

    pub(super) fn schedule_persist_window_state(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self.record_window_bounds(window, cx);
        let weak = cx.entity().downgrade();
        let task = window.spawn(cx, async move |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let _ = cx.update(|window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.persist_live_window_state(window, cx);
                    });
                }
            });
        });
        self._save_state_task = Some(task);
    }

    pub(super) fn restore_saved_session(
        &mut self,
        saved: SavedWindowState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut restored_any = false;
        for saved_tab in saved.tabs {
            let tab_id = Uuid::new_v4();
            let Some(root) = self.restore_pane_node(tab_id, &saved_tab.root, window, cx) else {
                continue;
            };
            let leaves = root.leaf_ids();
            let active_pane = leaves
                .get(saved_tab.active_pane_index)
                .copied()
                .unwrap_or_else(|| root.first_leaf_id());
            let zoomed_pane = if leaves.len() > 1 {
                saved_tab
                    .zoomed_pane_index
                    .and_then(|idx| leaves.get(idx).copied())
            } else {
                None
            };
            self.tabs.push(Tab {
                id: tab_id,
                root: Some(root),
                settings: None,
                sftp: None,
                connections: None,
                active_pane,
                custom_title: saved_tab.custom_title,
                color_tag: saved_tab.color_tag,
                zoomed_pane,
                broadcast_input: false,
                has_bell: false,
                has_activity: false,
                has_been_viewed: false,
                last_deactivated_at: None,
                finished_command: None,
                progress: ProgressState::None,
            });
            restored_any = true;
        }

        if !restored_any {
            return false;
        }

        self.sidebar_open = saved.sidebar_open;
        self.active_tab = saved.active_tab.min(self.tabs.len() - 1);
        if let Some(active) = self.tabs.get_mut(self.active_tab) {
            active.has_been_viewed = true;
        }
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.sync_secure_keyboard_entry(window, cx);
        cx.notify();
        true
    }

    pub(super) fn restore_pane_node(
        &mut self,
        tab_id: Uuid,
        node: &SavedPaneNode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<PaneNode<PaneEntry>> {
        match node {
            SavedPaneNode::Leaf { cwd } => {
                let working_dir = resolve_saved_cwd(cwd.as_deref())
                    .or_else(|| self.resolve_startup_directory());
                let font_config = self.current_font_config();
                let theme = self.theme.clone();
                let cursor_style = self.config.cursor_style.clone();
                let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
                let shell = self.config.default_shell.clone();
                match TerminalView::spawn_local_entity(
                    font_config,
                    theme,
                    &cursor_style,
                    scrollback,
                    working_dir,
                    shell,
                    cx,
                ) {
                    Ok(created) => {
                        let pane_id = created.read(cx).id();
                        self.configure_terminal_view(&created, cx);
                        let sub = self.subscribe_pane(tab_id, pane_id, &created, window, cx);
                        Some(PaneNode::new_leaf(
                            pane_id,
                            PaneEntry {
                                view: created,
                                _subscription: sub,
                            },
                        ))
                    }
                    Err(err) => {
                        error!("failed to restore local PTY pane: {err}");
                        None
                    }
                }
            }
            SavedPaneNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let first_node = self.restore_pane_node(tab_id, first, window, cx);
                let second_node = self.restore_pane_node(tab_id, second, window, cx);
                match (first_node, second_node) {
                    (Some(f), Some(s)) => Some(PaneNode::Split {
                        split_id: Uuid::new_v4(),
                        axis: (*axis).into(),
                        ratio: ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO),
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    pub(super) fn show_setup_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.overlay = None;
        let cfg = self.config.clone();
        let schemes = self.schemes.clone();
        let ui_font = self.ui_font_family.clone();
        let view = cx.new(|cx| SetupScreen::new(cfg, schemes, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &view,
            window,
            |this, _, event: &SetupEvent, window, cx| match event {
                SetupEvent::ThemeChanged {
                    ui_theme_id,
                    color_scheme_id,
                } => {
                    this.config.ui_theme = ui_theme_id.clone();
                    this.config.color_scheme = color_scheme_id.clone();
                    this.apply_config_to_views(window, cx);
                }
                SetupEvent::Complete {
                    config,
                    unlocked_store,
                } => {
                    this.config = (**config).clone();
                    this.config.reload_synced_dotfiles();
                    this.setup_screen = None;
                    bind_keys_with_overrides(cx, &this.config.keybindings);
                    this.apply_config_to_views(window, cx);
                    let adopted = unlocked_store
                        .as_ref()
                        .and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
                    if let Some(store) = adopted {
                        let remember = this.config.remember_in_keychain;
                        this.sidebar.update(cx, |sb, cx| {
                            sb.adopt_unlocked_store(store, remember, cx);
                        });
                    } else {
                        let cfg_for_sidebar = this.config.clone();
                        this.sidebar.update(cx, |sb, cx| {
                            sb.reload_from_config(cfg_for_sidebar, cx);
                        });
                    }
                    this.sidebar_open = false;
                    if this.tabs.is_empty() {
                        this.add_local_tab(window, cx);
                    } else {
                        this.focus_active_terminal(window, cx);
                    }
                    cx.notify();
                }
            },
        );
        self.setup_screen = Some(ActiveSetup { view, _sub: sub });
        self.apply_window_title(window, "Welcome — Fjord");
        self.sync_secure_keyboard_entry(window, cx);
        cx.notify();
    }

    pub(super) fn current_font_config(&self) -> TerminalFontConfig {
        TerminalFontConfig {
            family: self.mono_font_family.clone(),
            size: self.font_size,
            line_height: self.config.line_height.clamp(1.0, 1.8),
            weight: self.config.font_weight.clone(),
            ligatures: self.config.font_ligatures,
        }
    }

    /// Ensure this machine has an encrypted session backup registered under `devices/<id>.fjord`
    /// once the vault is unlocked.
    pub(super) fn ensure_device_backup_registered(&mut self, cx: &mut Context<Self>) {
        let (unlocked, has_own_device) = {
            let sb = self.sidebar.read(cx);
            let own = sb
                .snapshot()
                .devices
                .iter()
                .any(|d| d.id == self.config.device_id);
            (sb.is_unlocked(), own)
        };
        if unlocked && !has_own_device {
            self.backup_device_profile(true, cx);
        }
    }

    pub(super) fn restore_device_session(&mut self, device_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let maybe_json = {
            let sb = self.sidebar.read(cx);
            sb.snapshot()
                .devices
                .iter()
                .find(|d| d.id == device_id && d.os == current_os_id())
                .and_then(|d| d.window_state_json.clone())
        };
        let Some(json) = maybe_json else {
            return;
        };
        let Some(app_state) = parse_saved_app_state_json(&json) else {
            return;
        };
        if app_state.windows.is_empty() {
            return;
        }
        write_app_state_snapshot(app_state.clone());
        let before_count = self.tabs.len();
        let mut restored_any = false;
        for saved_win in app_state.windows {
            if self.restore_saved_session(saved_win, window, cx) {
                restored_any = true;
            }
        }
        if restored_any {
            self.close_settings_tab(false, window, cx);
            if before_count < self.tabs.len() {
                self.select_tab(before_count, window, cx);
            }
            self.schedule_persist_window_state(window, cx);
        }
    }

    pub(super) fn apply_config_to_views(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme = Theme::compose(
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        sync_native_window_appearance(window, self.theme.is_ui_dark());
        crate::theme::sync_macos_thin_strokes(self.config.macos_thin_strokes);
        self.font_size = self.config.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.mono_font_family =
            resolve_mono_font_family(window, self.config.font_family.as_deref()).into();

        let new_theme = self.theme.clone();
        let new_font_cfg = self.current_font_config();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback_lines = self.config.scrollback_lines.clamp(500, 100_000);

        self.sidebar.update(cx, |sb, cx| {
            sb.set_theme(new_theme.clone(), cx);
        });

        self.forwards
            .set_auto_reconnect(self.config.ssh_auto_reconnect);
        global_broker().update_config(McpPolicyConfig {
            enabled: self.config.mcp_enabled,
            default_grant_mins: self.config.mcp_default_grant_mins,
            allow_local_sessions: self.config.mcp_allow_local_sessions,
            allow_readonly_auto_approve: self.config.mcp_allow_readonly_auto_approve,
            vault_dir: self.config.vault_dir.clone(),
        });
        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
        let copy_on_select = self.config.copy_on_select;
        let right_click_copy_paste = self.config.right_click_copy_paste;
        let min_contrast = self.config.minimum_contrast;
        let word_selection_mode = self.config.word_selection_mode.clone();
        let cursor_blink = self.config.cursor_blink;
        let triggers = self.compiled_trigger_specs();
        let sftp_theme = Theme::resolve_surface(
            self.config.sftp_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let settings_theme = Theme::resolve_surface(
            self.config.settings_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let sftp_prefs = self.config.sftp_view_prefs();
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp {
                sftp.view.update(cx, |view, cx| {
                    view.set_theme(sftp_theme.clone(), cx);
                    view.set_prefs(sftp_prefs.clone(), cx);
                });
            }
            if let Some(connections) = &tab.connections {
                connections
                    .view
                    .update(cx, |modal, cx| modal.set_theme(settings_theme.clone(), cx));
            }
            tab.for_each_view(&mut |view_entity| {
                let effective_theme = view_entity
                    .read(cx)
                    .scheme_override()
                    .map(|scheme_name| {
                        Theme::compose(&self.config.ui_theme, scheme_name, &self.schemes)
                    })
                    .unwrap_or_else(|| new_theme.clone());
                view_entity.update(cx, |view, cx| {
                    view.set_theme(effective_theme, cx);
                    view.set_font_config(new_font_cfg.clone(), cx);
                    view.set_scrollback_lines(scrollback_lines);
                    view.set_cursor_style(&cursor_style, cx);
                    view.set_confirm_multiline_paste(self.config.confirm_multiline_paste);
                    view.set_ssh_auto_reconnect(self.config.ssh_auto_reconnect);
                    view.set_copy_on_select(copy_on_select);
                    view.set_right_click_copy_paste(right_click_copy_paste);
                    view.set_option_as_alt(option_as_alt);
                    view.set_minimum_contrast(min_contrast, cx);
                    view.set_word_selection_mode(&word_selection_mode);
                    view.set_cursor_blink(cursor_blink, cx);
                    view.set_triggers(&triggers, cx);
                });
            });
        }
        if let Some(ActiveOverlay::SshEventLog { view, .. }) = &self.overlay {
            view.update(cx, |m, cx| m.set_theme(new_theme.clone(), cx));
        }
        self.sync_secure_keyboard_entry(window, cx);
        cx.notify();
    }

    pub(super) fn apply_theme_preview(
        &mut self,
        ui_theme_id: &str,
        color_scheme_id: &str,
        sftp_theme_id: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let new_theme = Theme::compose(ui_theme_id, color_scheme_id, &self.schemes);
        let sftp_theme =
            Theme::resolve_surface(sftp_theme_id, ui_theme_id, color_scheme_id, &self.schemes);
        self.theme = new_theme.clone();
        sync_native_window_appearance(window, self.theme.is_ui_dark());
        self.sidebar.update(cx, |sb, cx| {
            sb.set_theme(new_theme.clone(), cx);
        });
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp {
                sftp.view
                    .update(cx, |view, cx| view.set_theme(sftp_theme.clone(), cx));
            }
            tab.for_each_view(&mut |view_entity| {
                let effective_theme = view_entity
                    .read(cx)
                    .scheme_override()
                    .map(|scheme_name| Theme::compose(ui_theme_id, scheme_name, &self.schemes))
                    .unwrap_or_else(|| new_theme.clone());
                view_entity.update(cx, |view, cx| {
                    view.set_theme(effective_theme, cx);
                });
            });
        }
        cx.notify();
    }

    pub(super) fn sync_secure_keyboard_entry(&self, window: &Window, cx: &App) {
        if !window.is_window_active() {
            set_window_secure_keyboard_entry(self.window_secure_id, false);
            return;
        }
        let vault_unlocked = self.sidebar.read(cx).is_unlocked();
        let settings_entering_secret = self
            .tabs
            .get(self.active_tab)
            .and_then(|t| t.settings.as_ref())
            .is_some_and(|s| s.view.read(cx).is_entering_secret());
        let conn_mgr_entering_secret = self
            .tabs
            .get(self.active_tab)
            .and_then(|t| t.connections.as_ref())
            .is_some_and(|c| c.view.read(cx).is_entering_secret(cx));
        let sensitive_overlay = self.setup_screen.is_some()
            || self.mfa_modal.is_some()
            || self.mcp_modal.is_some()
            || settings_entering_secret
            || conn_mgr_entering_secret
            || (self.sidebar_open && !vault_unlocked)
            || matches!(self.overlay, Some(ActiveOverlay::QuickConnect { .. }));
        set_window_secure_keyboard_entry(
            self.window_secure_id,
            self.config.secure_keyboard_entry || sensitive_overlay,
        );
    }

    fn effective_profile_username(&self, profile: &HostProfile) -> String {
        profile
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| self.config.default_ssh_user.clone())
            .unwrap_or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".to_string())
            })
    }

    fn find_matching_saved_host(
        &self,
        host: &str,
        port: u16,
        username: &str,
        cx: &App,
    ) -> Option<HostProfile> {
        let sb = self.sidebar.read(cx);
        if !sb.is_unlocked() {
            return None;
        }
        sb.snapshot()
            .hosts
            .iter()
            .find(|h| {
                h.hostname.eq_ignore_ascii_case(host)
                    && h.port == port
                    && self.effective_profile_username(h) == username
            })
            .cloned()
    }

    pub(crate) fn save_host_password_to_vault(
        &mut self,
        host: String,
        port: u16,
        username: String,
        password: zeroize::Zeroizing<String>,
        cx: &mut Context<Self>,
    ) {
        if password.is_empty() || !self.sidebar.read(cx).is_unlocked() {
            return;
        }
        let mut profile = match self.find_matching_saved_host(&host, port, &username, cx) {
            Some(existing) => existing,
            None => HostProfile::new(
                host.clone(),
                host,
                port,
                if username.is_empty() {
                    None
                } else {
                    Some(username)
                },
                None,
            ),
        };
        profile.password = Some(password.to_string());
        if let Err(err) = self.sidebar.update(cx, |sb, cx| sb.save_host(profile, cx)) {
            warn!("Could not save SSH password to vault: {err}");
        }
    }

    pub(crate) fn show_mfa_prompt(
        &mut self,
        prompt: KeyboardInteractivePrompt,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> async_channel::Receiver<()> {
        let (done_tx, done_rx) = async_channel::bounded::<()>(1);
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let save_password_label = if prompt.is_password_prompt && self.sidebar.read(cx).is_unlocked()
        {
            match self.find_matching_saved_host(&prompt.host, prompt.port, &prompt.username, cx) {
                Some(existing) => Some(format!("Save password for {} in vault", existing.name)),
                None => Some("Save host & password to vault".to_string()),
            }
        } else {
            None
        };
        let view = cx.new(|cx| {
            MfaModal::new(theme, ui_font, prompt, save_password_label, window, cx)
        });
        let sub = cx.subscribe_in(&view, window, |this, _view, event: &MfaModalEvent, window, cx| {
            match event {
                MfaModalEvent::Closed => {
                    this.mfa_modal = None;
                    this.focus_active_terminal(window, cx);
                    // Wake any MCP approval that was deferred while MFA was open.
                    global_broker().notify_ui();
                    cx.notify();
                }
            }
        });
        self.mfa_modal = Some(ActiveMfa {
            view,
            _sub: sub,
            _done_tx: done_tx,
        });
        cx.notify();
        done_rx
    }

    pub(crate) fn active_mcp_approval_id(&self, cx: &App) -> Option<Uuid> {
        self.mcp_modal
            .as_ref()
            .map(|m| m.view.read(cx).approval_id())
    }

    pub(crate) fn dismiss_stale_mcp_approval(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.mcp_modal.take().is_some() {
            self.focus_active_terminal(window, cx);
            cx.notify();
        }
    }

    pub(crate) fn show_mcp_approval(
        &mut self,
        approval_id: Uuid,
        client_label: String,
        kind: ApprovalKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Defer MCP approval modals while first-run setup or an SSH MFA/password prompt is active
        // so keystrokes meant for SSH/vault credentials can never land in an MCP modal.
        if self.setup_screen.is_some() || self.mfa_modal.is_some() {
            return;
        }
        if self.active_mcp_approval_id(cx) == Some(approval_id) {
            return;
        }
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let mono_font = self.mono_font_family.clone();
        let view = cx.new(|cx| {
            McpApprovalModal::new(
                approval_id,
                client_label,
                kind,
                theme,
                ui_font,
                mono_font,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &view,
            window,
            |this, _view, event: &McpApprovalModalEvent, window, cx| match event {
                McpApprovalModalEvent::Closed => {
                    this.mcp_modal = None;
                    this.focus_active_terminal(window, cx);
                    // Immediately pop the next queued approval if one is waiting.
                    if let Some((next_id, next_client, next_kind)) =
                        global_broker().peek_pending_approval()
                    {
                        this.show_mcp_approval(next_id, next_client, next_kind, window, cx);
                    }
                    cx.notify();
                }
            },
        );
        self.mcp_modal = Some(ActiveMcpApproval { view, _sub: sub });
        // Intentionally do NOT steal OS window focus from other apps (prevents accidental Enter
        // approval while typing in another window). Notify via desktop notification instead.
        if self.config.desktop_notifications {
            send_desktop_notification(
                "Fjord MCP Approval Required".to_string(),
                "An MCP client is waiting for your approval in Fjord.".to_string(),
            );
        }
        cx.notify();
    }

    pub(super) fn open_mcp_activity_log(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let mono_font = self.mono_font_family.clone();
        let modal = cx.new(|cx| McpActivityModal::new(theme, ui_font, mono_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &McpActivityModalEvent, window, cx| match event {
                McpActivityModalEvent::Closed => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::McpActivityLog {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn toggle_share_pane_with_mcp(
        &mut self,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let broker = global_broker();
        if broker.shared_session_info(pane_id).is_some() {
            broker.revoke_session(pane_id);
            if let Some(view) = self.find_pane_view(pane_id) {
                view.update(cx, |v, cx| v.show_toast("MCP access revoked for this pane", cx));
            }
            cx.notify();
            return;
        }

        if !self.config.mcp_enabled {
            self.open_settings_at(SettingsSection::Mcp, window, cx);
            return;
        }

        let Some(view) = self.find_pane_view(pane_id) else {
            return;
        };
        let (kind, label, handle) = {
            let v = view.read(cx);
            let k = match v.session_kind() {
                SessionKind::Local => SessionTargetKind::Local,
                SessionKind::Ssh => SessionTargetKind::Ssh,
            };
            let lbl = v
                .ssh_config()
                .map(|c| c.display_target())
                .unwrap_or_else(|| v.pane_header_info().app_name.to_string());
            (k, lbl, v.mcp_handle())
        };
        let mins = self.config.mcp_default_grant_mins.clamp(1, 120);
        match broker.share_session(
            pane_id,
            kind,
            label,
            handle,
            Duration::from_secs(u64::from(mins) * 60),
            false,
        ) {
            Ok(()) => {
                view.update(cx, |v, cx| {
                    v.show_toast(format!("Shared pane with MCP for {mins} min"), cx);
                });
            }
            Err(err) => {
                view.update(cx, |v, cx| v.show_toast(err, cx));
            }
        }
        cx.notify();
    }

    /// Scrub decrypted UI overlays, active MFA/Quick Connect modals, port forwards, closed-tab
    /// SSH passwords, and SFTP cached session passwords/channels in this window when vault locks.
    pub(super) fn cleanup_unlocked_ui_state(&mut self, cx: &mut Context<Self>) {
        // Close all interactive overlays (Tools, Command Palette, Quick Connect) and active MFA
        // prompts so entered secrets and decrypted vault views never linger after auto-lock.
        self.overlay = None;
        self.mfa_modal = None;
        self.mcp_modal = None;
        self.forwards.stop_all();
        self.pane_forwards.clear();
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp {
                sftp.view.update(cx, |v, cx| v.purge_cached_credentials(cx));
            }
        }
        for item in &mut self.closed_items {
            match item {
                ClosedItem::LocalTab(_) => {}
                ClosedItem::SshTab { config, .. } => {
                    *config = config.without_password();
                }
                ClosedItem::SplitPane { ssh: Some((config, _, _)), .. } => {
                    *config = config.without_password();
                }
                ClosedItem::SplitPane { ssh: None, .. } => {}
            }
        }
    }

    /// Coordinate vault locking across every open Fjord window so locking (or Auto-Locking) one
    /// window can never leave a sibling window's `VaultKey`, `VaultSnapshot`, or SFTP session
    /// credentials unlocked in RAM.
    pub(super) fn broadcast_global_vault_lock(&mut self, cx: &mut Context<Self>) {
        let origin_window_id = self.window_id;
        cx.defer(move |cx| {
            for handle in cx.windows() {
                if let Some(ws_handle) = handle.downcast::<Workspace>() {
                    let _ = ws_handle.update(cx, |ws, _window, cx| {
                        if ws.window_id != origin_window_id {
                            ws.apply_global_vault_lock(cx);
                        }
                    });
                }
            }
        });
    }

    pub(crate) fn apply_global_vault_lock(&mut self, cx: &mut Context<Self>) {
        self.sidebar.update(cx, |sb, cx| sb.lock_vault_local(cx));
        self.cleanup_unlocked_ui_state(cx);
        cx.notify();
    }

    pub(super) fn record_activity(&mut self) {
        self.last_activity = Instant::now();
        self.last_activity_wall = SystemTime::now();
        record_global_activity();
    }

    pub(super) fn check_vault_auto_lock(&mut self, cx: &mut Context<Self>) {
        let mins = self.config.vault_auto_lock_mins;
        if mins == 0 || !self.sidebar.read(cx).is_unlocked() {
            return;
        }
        let timeout = Duration::from_secs(u64::from(mins) * 60);
        // Check shared global activity across all windows so active typing in Window 2 resets the
        // idle timer for Window 1, and expiring idle/sleep locks every window simultaneously.
        let (global_mono_expired, global_wall_expired) = global_activity_expired(timeout);
        let local_mono_expired = self.last_activity.elapsed() >= timeout;
        let local_wall_expired = SystemTime::now()
            .duration_since(self.last_activity_wall)
            .is_ok_and(|d| d >= timeout);
        let has_global_wall = GLOBAL_LAST_ACTIVITY_WALL_MS.load(Ordering::Relaxed) > 0;
        let mono_expired = global_mono_expired && local_mono_expired;
        let wall_expired = if has_global_wall {
            global_wall_expired
        } else {
            local_wall_expired
        };
        if mono_expired || wall_expired {
            info!(
                idle_mins = mins,
                wall_expired,
                "Auto-locking encrypted vault after inactivity timeout"
            );
            self.sidebar.update(cx, |sb, cx| sb.lock_vault(cx));
            cx.notify();
        }
    }

}
