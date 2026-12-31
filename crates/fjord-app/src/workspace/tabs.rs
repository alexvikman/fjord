//! Tab and split-pane lifecycle, focus management, renaming, broadcast input, and quit guards.

use super::*;

impl Workspace {
    pub(super) fn active_pane_view(&self) -> Option<Entity<TerminalView>> {
        self.tabs
            .get(self.active_tab)
            .and_then(|tab| tab.active_view().cloned())
    }

    pub(super) fn focus_active_terminal(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(mfa) = &self.mfa_modal {
            mfa.view.read(cx).focus_handle(cx).focus(window, cx);
            return;
        }
        if let Some(mcp) = &self.mcp_modal {
            mcp.view.read(cx).focus_handle(cx).focus(window, cx);
            return;
        }
        if let Some(settings) = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.settings.as_ref())
        {
            settings.view.read(cx).focus_handle(cx).focus(window, cx);
        } else if let Some(sftp) = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.sftp.as_ref())
        {
            sftp.view.read(cx).focus_handle(cx).focus(window, cx);
        } else if let Some(connections) = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.connections.as_ref())
        {
            connections.view.read(cx).focus_handle(cx).focus(window, cx);
        } else if let Some(view) = self.active_pane_view() {
            view.update(cx, |view, cx| view.focus(window, cx));
        }
    }

    pub(super) fn active_ssh_config(&self, cx: &App) -> Option<SshConfig> {
        self.active_pane_view()
            .and_then(|view| view.read(cx).ssh_config().cloned())
    }

    pub(super) fn run_snippet_text(&mut self, command: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(view) = self.active_pane_view() else {
            return;
        };
        let payload = if command.ends_with('\n') || command.ends_with('\r') {
            command.to_string()
        } else {
            format!("{command}\r")
        };
        let needs_confirm = self.config.confirm_multiline_paste
            && (command.contains('\n')
                || command.contains('\r')
                || command.chars().any(|c| c.is_control() && c != '\t'));
        if needs_confirm {
            let trimmed: String = fjord_ssh::sanitize_terminal_text(command.trim())
                .chars()
                .take(120)
                .collect();
            let prompt = window.prompt(
                PromptLevel::Warning,
                "Run multi-line or control-character snippet?",
                Some(&format!(
                    "This snippet contains newlines or control characters and will execute immediately:\n\n{trimmed}"
                )),
                &[PromptButton::cancel("Cancel"), PromptButton::ok("Run Snippet")],
                cx,
            );
            let target_view = view.clone();
            cx.spawn_in(window, async move |_weak, cx| {
                if matches!(prompt.await, Ok(1)) {
                    let _ = cx.update(|window, cx| {
                        target_view.update(cx, |v, cx| {
                            v.perform_paste(payload, cx);
                            v.focus(window, cx);
                        });
                    });
                }
            })
            .detach();
            return;
        }
        view.update(cx, |view, cx| {
            view.perform_paste(payload, cx);
            view.focus(window, cx);
        });
    }

    pub(super) fn subscribe_pane(
        &self,
        tab_id: Uuid,
        pane_id: Uuid,
        view: &Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Subscription {
        cx.subscribe_in(
            view,
            window,
            move |this, _entity, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::Focused => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::TitleChanged | TerminalViewEvent::Exited => {
                    this.sync_window_title(window, cx);
                    this.schedule_persist_window_state(window, cx);
                    cx.notify();
                }
                TerminalViewEvent::RequestClose => {
                    this.close_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::RequestReconnect { quiet } => {
                    this.reconnect_pane_by_id(tab_id, pane_id, *quiet, window, cx);
                }
                TerminalViewEvent::RequestEditHost => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.open_connection_manager_for_pane(Some((tab_id, pane_id)), window, cx);
                }
                TerminalViewEvent::RequestConnectSsh => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.open_connection_manager_for_pane(Some((tab_id, pane_id)), window, cx);
                }
                TerminalViewEvent::RequestQuickConnectSsh => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.open_quick_connect_with_target(
                        SshLaunchTarget::ReplacePane { tab_id, pane_id },
                        window,
                        cx,
                    );
                }
                TerminalViewEvent::RequestExportScrollback => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.export_active_scrollback(window, cx);
                }
                TerminalViewEvent::RequestToggleSessionLog => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.toggle_active_session_logging(window, cx);
                }
                TerminalViewEvent::RequestShowSshEventLog => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.open_ssh_event_log(window, cx);
                }
                TerminalViewEvent::RequestRestartSession => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.restart_active_session(window, cx);
                }
                TerminalViewEvent::RequestTriggerSshRekey => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.trigger_active_ssh_rekey(window, cx);
                }
                TerminalViewEvent::RequestToggleShareMcp => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.toggle_share_pane_with_mcp(pane_id, window, cx);
                }
                TerminalViewEvent::SplitRight => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Vertical, window, cx);
                }
                TerminalViewEvent::SplitDown => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Horizontal, window, cx);
                }
                TerminalViewEvent::Bell => {
                    match this.config.bell_mode.as_str() {
                        "visual" => {
                            if let Some(pane_view) = this
                                .tabs
                                .iter()
                                .find(|t| t.id == tab_id)
                                .and_then(|t| t.root.as_ref())
                                .and_then(|r| r.find(pane_id))
                                .map(|entry| entry.view.clone())
                            {
                                pane_view.update(cx, |v, cx| v.trigger_visual_bell(cx));
                            }
                            cx.notify();
                        }
                        "sound" => {
                            crate::security::play_system_beep();
                        }
                        _ => {}
                    }
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id) {
                        if tab_idx != this.active_tab {
                            this.tabs[tab_idx].has_bell = true;
                            cx.notify();
                        }
                        if !window.is_window_active() && this.config.desktop_notifications {
                            let title = this.tabs[tab_idx]
                                .custom_title
                                .clone()
                                .or_else(|| {
                                    this.tabs[tab_idx]
                                        .active_view()
                                        .map(|v| v.read(cx).default_tab_title().to_string())
                                })
                                .unwrap_or_else(|| "Fjord".to_string());
                            let note = TerminalNotification {
                                title: Some(title),
                                body: "Terminal bell".to_string(),
                            };
                            this.handle_terminal_notification(&note, window);
                        }
                    }
                }
                TerminalViewEvent::Activity => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                        && !this.tabs[tab_idx].has_activity
                        && this.tabs[tab_idx].has_been_viewed
                        && this.tabs[tab_idx]
                            .last_deactivated_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(600))
                    {
                        this.tabs[tab_idx].has_activity = true;
                        if this.config.highlight_tab_activity {
                            cx.notify();
                        }
                    }
                }
                TerminalViewEvent::CommandFinished {
                    exit_code,
                    duration_secs,
                } => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id) {
                        if tab_idx != this.active_tab
                            && (*duration_secs >= 3 || exit_code.is_some_and(|c| c != 0))
                        {
                            this.tabs[tab_idx].finished_command = Some(*exit_code);
                            if this.config.highlight_tab_activity {
                                cx.notify();
                            }
                        }
                        let min_secs = u64::from(this.config.notify_command_min_secs);
                        if this.config.desktop_notifications
                            && min_secs > 0
                            && *duration_secs >= min_secs
                            && !window.is_window_active()
                        {
                            let title = this.tabs[tab_idx]
                                .custom_title
                                .clone()
                                .or_else(|| {
                                    this.tabs[tab_idx]
                                        .active_view()
                                        .map(|v| v.read(cx).default_tab_title().to_string())
                                })
                                .unwrap_or_else(|| "Fjord".to_string());
                            let body = match exit_code {
                                Some(0) | None => {
                                    format!("Command finished in {}s", duration_secs)
                                }
                                Some(code) => {
                                    format!("Command failed (exit {code}) after {}s", duration_secs)
                                }
                            };
                            let note = TerminalNotification {
                                title: Some(title),
                                body,
                            };
                            this.handle_terminal_notification(&note, window);
                        }
                    }
                }
                TerminalViewEvent::TriggerMatched(ev) => {
                    match ev.action {
                        TriggerActionKind::Bell => {
                            match this.config.bell_mode.as_str() {
                                "visual" => {
                                    if let Some(pane_view) = this
                                        .tabs
                                        .iter()
                                        .find(|t| t.id == tab_id)
                                        .and_then(|t| t.root.as_ref())
                                        .and_then(|r| r.find(pane_id))
                                        .map(|entry| entry.view.clone())
                                    {
                                        pane_view.update(cx, |v, cx| v.trigger_visual_bell(cx));
                                    }
                                    cx.notify();
                                }
                                "sound" => crate::security::play_system_beep(),
                                _ => {}
                            }
                            if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                                && tab_idx != this.active_tab
                            {
                                this.tabs[tab_idx].has_bell = true;
                                cx.notify();
                            }
                        }
                        TriggerActionKind::Notify => {
                            if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id) {
                                if tab_idx != this.active_tab {
                                    this.tabs[tab_idx].has_bell = true;
                                    cx.notify();
                                }
                                if let Some(pane_view) = this.tabs[tab_idx]
                                    .root
                                    .as_ref()
                                    .and_then(|r| r.find(pane_id))
                                    .map(|entry| entry.view.clone())
                                {
                                    let toast = format!("Trigger: {}", ev.rule_name);
                                    pane_view.update(cx, |v, cx| v.show_toast(toast, cx));
                                }
                            }
                            let note = TerminalNotification {
                                title: Some(format!("Fjord · {}", ev.rule_name)),
                                body: ev.matched_line.clone(),
                            };
                            this.handle_terminal_notification(&note, window);
                        }
                        TriggerActionKind::Highlight => {}
                    }
                }
                TerminalViewEvent::ProgressChanged(progress) => {
                    if let Some(tab) = this.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.progress = *progress;
                        cx.notify();
                    }
                }
                TerminalViewEvent::Notification(note) => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                    {
                        this.tabs[tab_idx].has_bell = true;
                        cx.notify();
                    }
                    this.handle_terminal_notification(note, window);
                }
                TerminalViewEvent::BroadcastBytes(bytes) => {
                    this.forward_broadcast_bytes(tab_id, pane_id, bytes, cx);
                }
                TerminalViewEvent::BroadcastPaste(text) => {
                    this.forward_broadcast_paste(tab_id, pane_id, text, cx);
                }
            },
        )
    }

    pub(super) fn resolve_startup_directory(&self) -> Option<PathBuf> {
        let candidate = self
            .config
            .startup_directory
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(fjord_vault::expand_user_path)?;
        let meta = std::fs::symlink_metadata(&candidate).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
        let canonical = std::fs::canonicalize(&candidate).ok()?;
        if let Ok(vault_canon) = std::fs::canonicalize(&self.config.vault_dir)
            && canonical.starts_with(&vault_canon)
        {
            return None;
        }
        Some(canonical)
    }

    pub(super) fn resolve_local_working_dir(
        &self,
        explicit_cwd: Option<PathBuf>,
        cx: &App,
    ) -> Option<PathBuf> {
        explicit_cwd
            .or_else(|| {
                self.config
                    .open_new_tab_in_cwd
                    .then(|| {
                        self.active_pane_view()
                            .and_then(|v| v.read(cx).current_working_dir())
                    })
                    .flatten()
            })
            .or_else(|| self.resolve_startup_directory())
    }

    pub(super) fn compiled_trigger_specs(&self) -> Vec<TriggerRuleSpec> {
        self.config
            .output_triggers
            .iter()
            .map(|t| TriggerRuleSpec {
                name: t.name.clone(),
                pattern: t.pattern.clone(),
                action: TriggerActionKind::from_config(&t.action),
                color: host_color_hex(t.color.as_deref()).map(RgbColor::from_hex),
                enabled: t.enabled,
            })
            .collect()
    }

    pub(super) fn configure_terminal_view(
        &self,
        view: &Entity<TerminalView>,
        cx: &mut Context<Self>,
    ) {
        let confirm_paste = self.config.confirm_multiline_paste;
        let ssh_auto_reconnect = self.config.ssh_auto_reconnect;
        let copy_on_select = self.config.copy_on_select;
        let right_click_copy_paste = self.config.right_click_copy_paste;
        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
        let min_contrast = self.config.minimum_contrast;
        let word_mode = self.config.word_selection_mode.clone();
        let cursor_blink = self.config.cursor_blink;
        let triggers = self.compiled_trigger_specs();
        view.update(cx, |v, cx| {
            v.set_confirm_multiline_paste(confirm_paste);
            v.set_ssh_auto_reconnect(ssh_auto_reconnect);
            v.set_copy_on_select(copy_on_select);
            v.set_right_click_copy_paste(right_click_copy_paste);
            v.set_option_as_alt(option_as_alt);
            v.set_minimum_contrast(min_contrast, cx);
            v.set_word_selection_mode(&word_mode);
            v.set_cursor_blink(cursor_blink, cx);
            v.set_triggers(&triggers, cx);
        });
    }

    pub(super) fn add_local_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.add_local_tab_in(None, window, cx);
    }

    pub(super) fn add_local_tab_in(
        &mut self,
        explicit_cwd: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb("tab:new_local");
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let working_dir = self.resolve_local_working_dir(explicit_cwd, cx);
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
            Ok(created) => self.register_tab(created, window, cx),
            Err(err) => {
                error!("failed to spawn local PTY terminal: {err}");
            }
        }
    }

    pub(super) fn add_ssh_tab(&mut self, config: SshConfig, window: &mut Window, cx: &mut Context<Self>) {
        self.add_ssh_tab_styled(config, None, None, window, cx);
    }

    pub(super) fn add_ssh_tab_styled(
        &mut self,
        config: SshConfig,
        custom_title: Option<String>,
        color_tag: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.add_ssh_tab_with_env(config, custom_title, color_tag, &[], window, cx);
    }

    pub(super) fn add_ssh_tab_with_env(
        &mut self,
        mut config: SshConfig,
        custom_title: Option<String>,
        color_tag: Option<String>,
        tags: &[String],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Uuid> {
        crate::diagnostics::record_breadcrumb("tab:new_ssh");
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        if config.proxy.is_none()
            && let Some(raw_proxy) = self
                .config
                .default_ssh_proxy
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            && let Ok(parsed) = fjord_ssh::SshProxyConfig::parse(raw_proxy)
        {
            config.proxy = Some(parsed);
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        let ssh_host_label = config.host.clone();
        let auto_log_all_ssh = self.config.auto_log_ssh_sessions;
        let log_timestamps = self.config.session_log_timestamps;

        match TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) {
            Ok(created) => {
                let pane_id = created.read(cx).id();
                if color_tag.is_some() || !tags.is_empty() {
                    let host_color = color_tag.clone();
                    created.update(cx, |v, cx| v.set_host_environment(host_color, tags, cx));
                }
                if auto_log_all_ssh {
                    start_auto_ssh_session_log(&created, &ssh_host_label, log_timestamps, cx);
                }
                self.register_tab_styled(created, custom_title, color_tag, window, cx);
                Some(pane_id)
            }
            Err(err) => {
                error!("failed to spawn SSH terminal: {err}");
                None
            }
        }
    }

    pub(super) fn register_tab(
        &mut self,
        created: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.register_tab_styled(created, None, None, window, cx);
    }

    pub(super) fn register_tab_styled(
        &mut self,
        created: Entity<TerminalView>,
        custom_title: Option<String>,
        color_tag: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = Uuid::new_v4();
        let pane_id = created.read(cx).id();
        self.configure_terminal_view(&created, cx);
        let subscription = self.subscribe_pane(tab_id, pane_id, &created, window, cx);

        if let Some(prev_tab) = self.tabs.get_mut(self.active_tab) {
            prev_tab.last_deactivated_at = Some(Instant::now());
        }
        self.tabs.push(Tab {
            id: tab_id,
            root: Some(PaneNode::new_leaf(
                pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: subscription,
                },
            )),
            settings: None,
            sftp: None,
            connections: None,
            active_pane: pane_id,
            custom_title,
            color_tag,
            zoomed_pane: None,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            has_been_viewed: true,
            last_deactivated_at: None,
            finished_command: None,
            progress: ProgressState::None,
        });
        self.active_tab = self.tabs.len() - 1;
        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn split_active_pane_local(
        &mut self,
        axis: SplitAxis,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.split_active_pane_local_in(axis, None, window, cx);
    }

    pub(super) fn split_active_pane_local_in(
        &mut self,
        axis: SplitAxis,
        explicit_cwd: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty()
            || self.tabs.get(self.active_tab).is_some_and(Tab::is_special)
        {
            self.add_local_tab_in(explicit_cwd, window, cx);
            return;
        }
        crate::diagnostics::record_breadcrumb("pane:split_local");
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let working_dir = self.resolve_local_working_dir(explicit_cwd, cx);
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
            Ok(created) => self.attach_split_pane(axis, created, window, cx),
            Err(err) => {
                error!("failed to spawn local split pane: {err}");
            }
        }
    }

    pub(super) fn split_active_pane_ssh(
        &mut self,
        axis: SplitAxis,
        mut config: SshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty()
            || self.tabs.get(self.active_tab).is_some_and(Tab::is_special)
        {
            self.add_ssh_tab(config, window, cx);
            return;
        }
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        if config.proxy.is_none()
            && let Some(raw_proxy) = self
                .config
                .default_ssh_proxy
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            && let Ok(parsed) = fjord_ssh::SshProxyConfig::parse(raw_proxy)
        {
            config.proxy = Some(parsed);
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        let ssh_host_label = config.host.clone();
        let auto_log_all_ssh = self.config.auto_log_ssh_sessions;
        let log_timestamps = self.config.session_log_timestamps;

        match TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) {
            Ok(created) => {
                if auto_log_all_ssh {
                    start_auto_ssh_session_log(&created, &ssh_host_label, log_timestamps, cx);
                }
                self.attach_split_pane(axis, created, window, cx)
            }
            Err(err) => {
                error!("failed to spawn SSH split pane: {err}");
            }
        }
    }

    pub(super) fn attach_split_pane(
        &mut self,
        axis: SplitAxis,
        created: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(self.active_tab).map(|t| t.id) else {
            self.register_tab(created, window, cx);
            return;
        };
        let new_pane_id = created.read(cx).id();
        self.configure_terminal_view(&created, cx);
        let subscription = self.subscribe_pane(tab_id, new_pane_id, &created, window, cx);

        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && let Some(root) = tab.root.take()
        {
            let target = tab.active_pane;
            let (updated_root, did_split) = root.split_pane(
                target,
                axis,
                new_pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: subscription,
                },
            );
            tab.root = Some(updated_root);
            if did_split {
                tab.active_pane = new_pane_id;
                // Unzoom when opening a new split so the newly created pane is visible.
                tab.zoomed_pane = None;
                let broadcast = tab.broadcast_input;
                created.update(cx, |view, _| view.set_broadcast_enabled(broadcast));
            }
        }

        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn focus_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tab_context_menu.take().is_some() {
            cx.notify();
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let changed = self.active_tab != tab_idx || self.tabs[tab_idx].active_pane != pane_id;
        if self.active_tab != tab_idx
            && let Some(prev_tab) = self.tabs.get_mut(self.active_tab)
        {
            prev_tab.last_deactivated_at = Some(Instant::now());
        }
        self.active_tab = tab_idx;
        self.tabs[tab_idx].active_pane = pane_id;
        self.tabs[tab_idx].has_been_viewed = true;
        self.tabs[tab_idx].last_deactivated_at = None;
        if changed {
            self.sync_window_title(window, cx);
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    pub(super) fn cycle_pane(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let Some(root) = tab.root.as_ref() else {
            return;
        };
        let next_id = if forward {
            root.next_leaf_id(tab.active_pane)
        } else {
            root.prev_leaf_id(tab.active_pane)
        };
        if let Some(next_id) = next_id {
            tab.active_pane = next_id;
            // If a pane is currently zoomed, keep the zoom following the newly focused pane so
            // the user never ends up typing blindly into a hidden background pane.
            if tab.zoomed_pane.is_some() {
                tab.zoomed_pane = Some(next_id);
            }
            if let Some(entry) = root.find(next_id) {
                entry.view.update(cx, |view, cx| view.focus(window, cx));
            }
            self.sync_window_title(window, cx);
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    pub(super) fn close_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb("pane:close");
        global_broker().revoke_session(pane_id);
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let tab = &mut self.tabs[tab_idx];
        let Some(root) = tab.root.take() else {
            self.close_tab_at(tab_idx, false, window, cx);
            return;
        };
        if root.pane_count() <= 1 {
            tab.root = Some(root);
            self.close_tab_at(tab_idx, false, window, cx);
            return;
        }

        // Snapshot closed split pane metadata so Cmd+Shift+T can reopen closed split panes too.
        let closed_pane_snapshot = root.find(pane_id).map(|entry| {
            let v = entry.view.read(cx);
            let ssh = v.ssh_config().cloned().map(|cfg| {
                (
                    cfg,
                    v.host_color().map(ToString::to_string),
                    v.env_badge().map(|b| b.to_string()),
                )
            });
            let local_cwd = if ssh.is_none() {
                v.current_working_dir()
            } else {
                None
            };
            ClosedItem::SplitPane {
                tab_id,
                local_cwd,
                ssh,
            }
        });

        // Release cached GPU textures and stop any host-owned port forwards for the closing pane.
        self.stop_pane_forwards(pane_id);
        if let Some(entry) = root.find(pane_id) {
            entry.view.update(cx, |v, _| v.release_gpu_images(window));
        }

        let (remaining, next_focus) = root.remove_pane(pane_id);
        match remaining {
            None => {
                self.close_tab_at(tab_idx, false, window, cx);
            }
            Some(new_root) => {
                if let Some(item) = closed_pane_snapshot {
                    self.push_closed_item(item);
                }
                let tab = &mut self.tabs[tab_idx];
                let focus_id = next_focus.unwrap_or_else(|| new_root.first_leaf_id());
                let focus_view = new_root.find(focus_id).map(|e| e.view.clone());
                let remaining_count = new_root.pane_count();
                tab.root = Some(new_root);
                tab.active_pane = focus_id;
                if tab.zoomed_pane == Some(pane_id) || remaining_count <= 1 {
                    tab.zoomed_pane = None;
                }
                if remaining_count <= 1 && tab.broadcast_input {
                    tab.broadcast_input = false;
                    tab.for_each_view(&mut |v| {
                        v.update(cx, |view, _| view.set_broadcast_enabled(false));
                    });
                }
                if tab_idx == self.active_tab {
                    if let Some(view) = focus_view {
                        view.update(cx, |v, cx| v.focus(window, cx));
                    }
                    self.sync_window_title(window, cx);
                }
                self.schedule_persist_window_state(window, cx);
                cx.notify();
            }
        }
    }

    pub(super) fn close_active_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let tab_id = tab.id;
            let pane_id = tab.active_pane;
            self.close_pane_by_id(tab_id, pane_id, window, cx);
        }
    }


    pub(super) fn select_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.tabs.len() {
            return;
        }
        self.clear_tab_hover_tooltip(cx);
        if index != self.active_tab {
            crate::diagnostics::record_breadcrumb("tab:switch");
        }
        // Explicitly clear focus on the deactivated tab so background SSH panes never retain
        // stale `is_focused == true` (which gates OSC 52 clipboard writes).
        if index != self.active_tab
            && let Some(prev_tab) = self.tabs.get_mut(self.active_tab)
        {
            prev_tab.last_deactivated_at = Some(Instant::now());
            prev_tab.for_each_view(&mut |view| {
                view.update(cx, |v, cx| v.sync_window_focus(false, window, cx));
            });
        }
        self.active_tab = index;
        self.tabs[index].has_bell = false;
        self.tabs[index].has_activity = false;
        self.tabs[index].has_been_viewed = true;
        self.tabs[index].last_deactivated_at = None;
        self.tabs[index].finished_command = None;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn has_active_sessions(&self, cx: &App) -> bool {
        let confirm_always = self.config.confirm_quit_always;
        let mut active = false;
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp
                && sftp.view.read(cx).has_active_transfers()
            {
                return true;
            }
            tab.for_each_view(&mut |view| {
                let v = view.read(cx);
                if v.is_exited() {
                    return;
                }
                if confirm_always || v.kind() == SessionKind::Ssh || v.is_busy() {
                    active = true;
                }
            });
            if active {
                return true;
            }
        }
        false
    }

    fn active_sftp_transfer_count(&self, cx: &App) -> usize {
        self.tabs
            .iter()
            .filter_map(|t| t.sftp.as_ref())
            .map(|s| s.view.read(cx).active_transfer_count())
            .sum()
    }

    pub(super) fn handle_window_should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            self.persist_closing_window_state(window, cx);
            return true;
        }
        self.prompt_confirm_quit(false, window, cx);
        false
    }

    pub(super) fn prompt_confirm_quit(
        &mut self,
        quit_app: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.quit_prompt_open {
            return;
        }
        self.quit_prompt_open = true;

        let sftp_active = self.active_sftp_transfer_count(cx);
        let detail = if sftp_active > 0 {
            format!(
                "All sessions and {sftp_active} active SFTP transfer{} will be cancelled.",
                if sftp_active == 1 { "" } else { "s" }
            )
        } else {
            "All sessions will be closed.".to_string()
        };

        let rx = window.prompt(
            PromptLevel::Warning,
            "Quit Fjord?",
            Some(&detail),
            &[PromptButton::ok("OK"), PromptButton::cancel("Cancel")],
            cx,
        );

        cx.spawn_in(window, async move |weak, cx| {
            let answer = rx.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.quit_prompt_open = false;
                if matches!(answer, Ok(0)) {
                    if quit_app {
                        mark_app_quitting();
                    }
                    this.persist_closing_window_state(window, cx);
                    this.confirmed_close = true;
                    if quit_app {
                        cx.quit();
                    } else {
                        window.remove_window();
                    }
                } else {
                    this.focus_active_terminal(window, cx);
                }
            });
        })
        .detach();
    }

    pub(super) fn on_quit(&mut self, _: &Quit, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            mark_app_quitting();
            self.persist_closing_window_state(window, cx);
            self.confirmed_close = true;
            cx.quit();
            return;
        }
        self.prompt_confirm_quit(true, window, cx);
    }

    pub(super) fn on_close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            self.persist_closing_window_state(window, cx);
            self.confirmed_close = true;
            window.remove_window();
            return;
        }
        self.prompt_confirm_quit(false, window, cx);
    }

    pub(super) fn close_tab_at(
        &mut self,
        index: usize,
        confirm_if_last: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_tab_at_inner(index, confirm_if_last, false, window, cx);
    }

    fn close_tab_at_inner(
        &mut self,
        index: usize,
        confirm_if_last: bool,
        force_close_sftp: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.tabs.len() {
            return;
        }
        crate::diagnostics::record_breadcrumb("tab:close");
        if self.tabs.len() == 1
            && confirm_if_last
            && self.config.confirm_before_quit
            && !self.confirmed_close
            && self.has_active_sessions(cx)
        {
            self.prompt_confirm_quit(false, window, cx);
            return;
        }

        if !force_close_sftp
            && let Some(sftp) = &self.tabs[index].sftp
        {
            let active = sftp.view.read(cx).active_transfer_count();
            if active > 0 {
                let tab_id = self.tabs[index].id;
                let detail = format!(
                    "{active} SFTP transfer{} still running in this tab will be cancelled.",
                    if active == 1 { " is" } else { "s are" }
                );
                let rx = window.prompt(
                    PromptLevel::Warning,
                    "Close SFTP tab?",
                    Some(&detail),
                    &[
                        PromptButton::ok("Cancel Transfers & Close"),
                        PromptButton::cancel("Keep Open"),
                    ],
                    cx,
                );
                cx.spawn_in(window, async move |weak, cx| {
                    let answer = rx.await;
                    let _ = weak.update_in(cx, |this, window, cx| {
                        if matches!(answer, Ok(0))
                            && let Some(idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        {
                            this.close_tab_at_inner(idx, confirm_if_last, true, window, cx);
                        }
                    });
                })
                .detach();
                return;
            }
        }

        if self.tabs[index].is_settings() {
            // Revert any unsaved live theme preview when closing the Settings tab directly.
            let saved_ui = self.config.ui_theme.clone();
            let saved_scheme = self.config.color_scheme.clone();
            let saved_sftp = self.config.sftp_theme.clone();
            self.apply_theme_preview(&saved_ui, &saved_scheme, saved_sftp.as_deref(), window, cx);
        } else {
            if let Some(root) = self.tabs[index].root.as_ref() {
                for pane_id in root.leaf_ids() {
                    global_broker().revoke_session(pane_id);
                }
            }
        }
        if self.tabs[index].is_settings() {
            // Already handled above.
        } else if self.tabs.len() > 1
            && let Some(root) = self.tabs[index].root.as_ref()
        {
            let mut leaf_counter = 0usize;
            let mut active_leaf_idx = None;
            let mut zoomed_leaf_idx = None;
            if let Some(saved_root) = capture_pane_node(
                root,
                self.tabs[index].active_pane,
                self.tabs[index].zoomed_pane,
                &mut leaf_counter,
                &mut active_leaf_idx,
                &mut zoomed_leaf_idx,
                cx,
            ) {
                self.push_closed_item(ClosedItem::LocalTab(SavedTab {
                    custom_title: self.tabs[index].custom_title.clone(),
                    color_tag: self.tabs[index].color_tag.clone(),
                    active_pane_index: active_leaf_idx.unwrap_or(0),
                    zoomed_pane_index: if saved_root.pane_count() > 1 {
                        zoomed_leaf_idx
                    } else {
                        None
                    },
                    root: saved_root,
                }));
            } else if let Some(view) = self.tabs[index].active_view() {
                let v = view.read(cx);
                if let Some(cfg) = v.ssh_config().cloned() {
                    let custom_title = self.tabs[index].custom_title.clone();
                    let color_tag = v
                        .host_color()
                        .map(ToString::to_string)
                        .or_else(|| self.tabs[index].color_tag.clone());
                    let env_badge = v.env_badge().map(|b| b.to_string());
                    self.push_closed_item(ClosedItem::SshTab {
                        config: cfg,
                        custom_title,
                        color_tag,
                        env_badge,
                    });
                }
            }
        }

        let removed_tab = self.tabs.remove(index);
        if let Some(root) = &removed_tab.root {
            for pid in root.leaf_ids() {
                self.stop_pane_forwards(pid);
            }
        }
        removed_tab.for_each_view(&mut |view| {
            view.update(cx, |v, _| v.release_gpu_images(window));
        });
        let removed_id = removed_tab.id;
        let return_to_tab = if index == self.active_tab {
            removed_tab.connections.as_ref().and_then(|c| c.return_to_tab)
        } else {
            None
        };
        if self
            .renaming_tab
            .as_ref()
            .is_some_and(|(id, _)| *id == removed_id)
        {
            self.renaming_tab = None;
        }
        if self.dock_drag.as_ref().is_some_and(|d| match &d.source {
            DockDragSource::Tab { tab_id, .. } | DockDragSource::Pane { tab_id, .. } => {
                *tab_id == removed_id
            }
        }) {
            self.dock_drag = None;
        }
        if self
            .tab_context_menu
            .as_ref()
            .is_some_and(|(id, _)| *id == removed_id)
        {
            self.tab_context_menu = None;
        }

        if self.tabs.is_empty() {
            self.persist_closing_window_state(window, cx);
            self.confirmed_close = true;
            window.remove_window();
            return;
        }

        if let Some(ret_id) = return_to_tab
            && let Some(ret_idx) = self.tabs.iter().position(|t| t.id == ret_id)
        {
            self.active_tab = ret_idx;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if index < self.active_tab {
            self.active_tab -= 1;
        }

        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn close_tab_by_id(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(idx) = self.tabs.iter().position(|tab| tab.id == id) {
            self.close_tab_at(idx, true, window, cx);
        }
    }

    pub(super) fn update_font_size(&mut self, new_size: f32, cx: &mut Context<Self>) {
        let clamped = new_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (clamped - self.font_size).abs() < f32::EPSILON {
            return;
        }
        self.font_size = clamped;
        self.config.font_size = clamped;
        let _ = self.config.save_os_settings();
        for tab in &self.tabs {
            tab.for_each_view(&mut |view_entity| {
                view_entity.update(cx, |view, cx| {
                    view.set_font_size(clamped, cx);
                });
            });
        }
        cx.notify();
    }

    pub(super) fn apply_window_title(&mut self, window: &mut Window, title: &str) {
        if self.last_window_title.as_deref() == Some(title) {
            return;
        }
        self.last_window_title = Some(title.to_string());
        window.set_window_title(title);
    }

    pub(super) fn sync_window_title(&mut self, window: &mut Window, cx: &App) {
        let next_title = if let Some(tab) = self.tabs.get(self.active_tab) {
            if tab.is_settings() {
                "Settings — Fjord".to_string()
            } else if tab.is_connections() {
                "Connection Manager — Fjord".to_string()
            } else if let Some(custom) = &tab.custom_title {
                format!("{custom} — Fjord")
            } else if let Some(sftp) = &tab.sftp {
                let host = sftp.view.read(cx).display_host().to_string();
                format!("SFTP · {host} — Fjord")
            } else if let Some(view) = tab.active_view() {
                let title = view.read(cx).default_tab_title();
                format!("{title} — Fjord")
            } else {
                "Fjord".to_string()
            }
        } else {
            "Fjord".to_string()
        };
        self.apply_window_title(window, &next_title);
    }


    pub(super) fn toggle_pane_zoom(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if tab.pane_count() <= 1 {
            tab.zoomed_pane = None;
            return;
        }
        if tab.zoomed_pane.is_some() {
            tab.zoomed_pane = None;
        } else {
            tab.zoomed_pane = Some(tab.active_pane);
        }
        self.focus_active_terminal(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn toggle_broadcast_input(&mut self, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if tab.pane_count() <= 1 && !tab.broadcast_input {
            return;
        }
        let next = !tab.broadcast_input;
        tab.broadcast_input = next;
        tab.for_each_view(&mut |view| {
            view.update(cx, |v, _| v.set_broadcast_enabled(next));
        });
        cx.notify();
    }

    pub(super) fn forward_broadcast_bytes(
        &self,
        tab_id: Uuid,
        source_pane_id: Uuid,
        bytes: &[u8],
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id && t.broadcast_input && t.zoomed_pane.is_none())
        else {
            return;
        };
        if let Some(root) = &tab.root {
            root.for_each_leaf(&mut |pane_id, entry| {
                if pane_id != source_pane_id {
                    entry.view.read(cx).write_broadcast_bytes(bytes);
                }
            });
        }
    }

    pub(super) fn forward_broadcast_paste(
        &self,
        tab_id: Uuid,
        source_pane_id: Uuid,
        text: &str,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id && t.broadcast_input && t.zoomed_pane.is_none())
        else {
            return;
        };
        if let Some(root) = &tab.root {
            root.for_each_leaf(&mut |pane_id, entry| {
                if pane_id != source_pane_id {
                    entry.view.read(cx).write_broadcast_paste(text);
                }
            });
        }
    }

    pub(super) fn equalize_active_splits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let changed = self
            .tabs
            .get_mut(self.active_tab)
            .and_then(|t| t.root.as_mut())
            .is_some_and(PaneNode::equalize_ratios);
        if changed {
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    fn push_closed_item(&mut self, item: ClosedItem) {
        if self.closed_items.len() >= 16 {
            self.closed_items.remove(0);
        }
        self.closed_items.push(item);
    }

    pub(super) fn reopen_closed_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(closed) = self.closed_items.pop() else {
            return;
        };
        match closed {
            ClosedItem::LocalTab(saved_tab) => {
                let tab_id = Uuid::new_v4();
                let Some(root) = self.restore_pane_node(tab_id, &saved_tab.root, window, cx) else {
                    return;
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
                    has_been_viewed: true,
                    last_deactivated_at: None,
                    finished_command: None,
                    progress: ProgressState::None,
                });
                self.active_tab = self.tabs.len() - 1;
                self.focus_active_terminal(window, cx);
                self.sync_window_title(window, cx);
                self.schedule_persist_window_state(window, cx);
                cx.notify();
            }
            ClosedItem::SshTab {
                config,
                custom_title,
                color_tag,
                env_badge,
            } => {
                let tags: Vec<String> = env_badge.into_iter().collect();
                self.add_ssh_tab_with_env(config, custom_title, color_tag, &tags, window, cx);
            }
            ClosedItem::SplitPane {
                tab_id,
                local_cwd,
                ssh,
            } => {
                if let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) {
                    self.active_tab = tab_idx;
                    if let Some((ssh_cfg, host_color, env_badge)) = ssh {
                        let tags: Vec<String> = env_badge.into_iter().collect();
                        self.split_active_pane_ssh_with_env(
                            SplitAxis::Vertical,
                            ssh_cfg,
                            host_color,
                            &tags,
                            window,
                            cx,
                        );
                    } else {
                        self.split_active_pane_local_in(
                            SplitAxis::Vertical,
                            local_cwd,
                            window,
                            cx,
                        );
                    }
                } else if let Some((ssh_cfg, host_color, env_badge)) = ssh {
                    let tags: Vec<String> = env_badge.into_iter().collect();
                    self.add_ssh_tab_with_env(ssh_cfg, None, host_color, &tags, window, cx);
                } else {
                    self.add_local_tab_in(local_cwd, window, cx);
                }
            }
        }
    }

    pub(super) fn split_active_pane_ssh_with_env(
        &mut self,
        axis: SplitAxis,
        mut config: SshConfig,
        host_color: Option<String>,
        tags: &[String],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Uuid> {
        if self.tabs.is_empty()
            || self.tabs.get(self.active_tab).is_some_and(Tab::is_special)
        {
            return self.add_ssh_tab_with_env(config, None, host_color, tags, window, cx);
        }
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        if config.proxy.is_none()
            && let Some(raw_proxy) = self
                .config
                .default_ssh_proxy
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            && let Ok(parsed) = fjord_ssh::SshProxyConfig::parse(raw_proxy)
        {
            config.proxy = Some(parsed);
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        let ssh_host_label = config.host.clone();
        let auto_log_all_ssh = self.config.auto_log_ssh_sessions;
        let log_timestamps = self.config.session_log_timestamps;

        match TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) {
            Ok(created) => {
                if auto_log_all_ssh {
                    start_auto_ssh_session_log(&created, &ssh_host_label, log_timestamps, cx);
                }
                let pane_id = created.read(cx).id();
                if host_color.is_some() || !tags.is_empty() {
                    created.update(cx, |v, cx| v.set_host_environment(host_color, tags, cx));
                }
                self.attach_split_pane(axis, created, window, cx);
                Some(pane_id)
            }
            Err(err) => {
                error!("failed to spawn SSH split pane: {err}");
                None
            }
        }
    }

    pub(super) fn reconnect_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        quiet: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let Some((view, base_cfg)) = self.tabs[tab_idx]
            .root
            .as_ref()
            .and_then(|r| r.find(pane_id))
            .and_then(|entry| {
                let cfg = entry.view.read(cx).ssh_config().cloned()?;
                Some((entry.view.clone(), cfg))
            })
        else {
            return;
        };

        // Re-resolve credentials from the unlocked Vault when this session matches a saved host
        // profile (so stored Vault passwords, identity files, and jump hosts work seamlessly on
        // auto-reconnect without keeping plaintext passwords in TerminalView memory).
        let matched_profile = {
            let default_user = self.config.default_ssh_user.as_deref();
            self.sidebar
                .read(cx)
                .snapshot()
                .hosts
                .iter()
                .find(|h| {
                    h.hostname.eq_ignore_ascii_case(&base_cfg.host)
                        && h.port == base_cfg.port
                        && h.username
                            .as_deref()
                            .filter(|u| !u.is_empty())
                            .or(default_user)
                            .is_none_or(|u| u == base_cfg.username)
                })
                .cloned()
        };

        let mut ssh_cfg = if let Some(profile) = matched_profile {
            self.ssh_config_for_host(&profile, cx)
        } else {
            base_cfg
        };
        ssh_cfg.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        ssh_cfg.host_key_policy = if self.config.host_key_policy == "strict" {
            HostKeyPolicy::Strict
        } else {
            HostKeyPolicy::TrustOnFirstUse
        };

        view.update(cx, |v, cx| {
            v.reconnect_in_place(ssh_cfg, quiet, cx);
            if tab_idx == self.active_tab {
                v.focus(window, cx);
            }
        });
        self.sync_window_title(window, cx);
        cx.notify();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn replace_pane_with_ssh(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        mut config: SshConfig,
        host_color: Option<String>,
        tags: &[String],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Uuid> {
        global_broker().revoke_session(pane_id);
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id && !t.is_special()) else {
            return self.add_ssh_tab_with_env(config, None, host_color, tags, window, cx);
        };
        if self.tabs[tab_idx]
            .root
            .as_ref()
            .and_then(|r| r.find(pane_id))
            .is_none()
        {
            return self.add_ssh_tab_with_env(config, None, host_color, tags, window, cx);
        }
        self.stop_pane_forwards(pane_id);
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        config.host_key_policy = if self.config.host_key_policy == "strict" {
            HostKeyPolicy::Strict
        } else {
            HostKeyPolicy::TrustOnFirstUse
        };
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        let ssh_host_label = config.host.clone();
        let auto_log_all_ssh = self.config.auto_log_ssh_sessions;
        let log_timestamps = self.config.session_log_timestamps;

        let Ok(created) = TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) else {
            error!("failed to spawn SSH session in target pane");
            return None;
        };
        if auto_log_all_ssh {
            start_auto_ssh_session_log(&created, &ssh_host_label, log_timestamps, cx);
        }

        let new_pane_id = created.read(cx).id();
        let broadcast = self.tabs[tab_idx].broadcast_input;
        self.configure_terminal_view(&created, cx);
        created.update(cx, |v, cx| {
            v.set_broadcast_enabled(broadcast);
            if host_color.is_some() || !tags.is_empty() {
                v.set_host_environment(host_color, tags, cx);
            }
        });
        let sub = self.subscribe_pane(tab_id, new_pane_id, &created, window, cx);

        if let Some(root) = self.tabs[tab_idx].root.as_mut() {
            if let Some(old_entry) = root.find(pane_id) {
                old_entry.view.update(cx, |v, _| v.release_gpu_images(window));
            }
            if root.replace_leaf(
                pane_id,
                new_pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: sub,
                },
            ) {
                self.active_tab = tab_idx;
                self.tabs[tab_idx].active_pane = new_pane_id;
                if self.tabs[tab_idx].zoomed_pane == Some(pane_id) {
                    self.tabs[tab_idx].zoomed_pane = Some(new_pane_id);
                }
                created.update(cx, |v, cx| v.focus(window, cx));
                self.sync_window_title(window, cx);
                self.schedule_persist_window_state(window, cx);
                cx.notify();
                return Some(new_pane_id);
            }
        }
        None
    }

    pub(super) fn replace_pane_with_local(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        cwd: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        global_broker().revoke_session(pane_id);
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id && !t.is_special()) else {
            return;
        };
        if self.tabs[tab_idx]
            .root
            .as_ref()
            .and_then(|r| r.find(pane_id))
            .is_none()
        {
            return;
        }
        self.stop_pane_forwards(pane_id);
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let shell = self.config.default_shell.clone();
        let resolved_cwd = self.resolve_local_working_dir(cwd, cx);

        let Ok(created) = TerminalView::spawn_local_entity(
            font_config,
            theme,
            &cursor_style,
            scrollback,
            resolved_cwd,
            shell,
            cx,
        ) else {
            error!("failed to restart local terminal pane");
            return;
        };

        let new_pane_id = created.read(cx).id();
        let broadcast = self.tabs[tab_idx].broadcast_input;
        self.configure_terminal_view(&created, cx);
        created.update(cx, |v, _| v.set_broadcast_enabled(broadcast));
        let sub = self.subscribe_pane(tab_id, new_pane_id, &created, window, cx);

        if let Some(root) = self.tabs[tab_idx].root.as_mut() {
            if let Some(old_entry) = root.find(pane_id) {
                old_entry.view.update(cx, |v, _| v.release_gpu_images(window));
            }
            if root.replace_leaf(
                pane_id,
                new_pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: sub,
                },
            ) {
                self.active_tab = tab_idx;
                self.tabs[tab_idx].active_pane = new_pane_id;
                if self.tabs[tab_idx].zoomed_pane == Some(pane_id) {
                    self.tabs[tab_idx].zoomed_pane = Some(new_pane_id);
                }
                created.update(cx, |v, cx| v.focus(window, cx));
                self.sync_window_title(window, cx);
                self.schedule_persist_window_state(window, cx);
                cx.notify();
            }
        }
    }

    pub(super) fn export_active_scrollback(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(view) = self.active_pane_view() else {
            return;
        };
        let transcript = view.read(cx).export_scrollback_text();
        let default_dir = dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let default_name = format!("fjord-session-{unix_secs}.log");
        let receiver = cx.prompt_for_new_path(&default_dir, Some(&default_name));
        let weak_view = view.downgrade();
        let task = window.spawn(cx, async move |cx| {
            let Ok(Ok(Some(dest_path))) = receiver.await else {
                return;
            };
            let dest_for_write = dest_path.clone();
            let write_res: Result<(), String> = cx
                .background_executor()
                .spawn(async move {
                    if let Ok(meta) = std::fs::symlink_metadata(&dest_for_write)
                        && meta.file_type().is_symlink()
                    {
                        return Err("Refusing to export scrollback over a symlink".to_string());
                    }
                    use std::io::Write as _;
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                    }
                    let mut file = opts
                        .open(&dest_for_write)
                        .map_err(|e| format!("{e}"))?;
                    if !file
                        .metadata()
                        .map_err(|e| format!("{e}"))?
                        .file_type()
                        .is_file()
                    {
                        return Err("Refusing non-regular export target".to_string());
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
                    }
                    file.write_all(transcript.as_bytes())
                        .map_err(|e| format!("{e}"))?;
                    file.sync_all().map_err(|e| format!("{e}"))?;
                    Ok(())
                })
                .await;
            let _ = cx.update(|_window, cx| {
                match write_res {
                    Ok(()) => {
                        let display_path = crate::diagnostics::shorten_path_for_debug(&dest_path);
                        info!(path = %display_path, "Exported terminal scrollback log");
                        if let Some(target) = weak_view.upgrade() {
                            target.update(cx, |v, cx| {
                                v.show_toast("Scrollback exported".to_string(), cx);
                            });
                        }
                    }
                    Err(err) => {
                        let display_path = crate::diagnostics::shorten_path_for_debug(&dest_path);
                        warn!(path = %display_path, "Failed to write exported scrollback: {err}");
                        if let Some(target) = weak_view.upgrade() {
                            target.update(cx, |v, cx| {
                                v.show_toast(format!("Export failed: {err}"), cx);
                            });
                        }
                    }
                }
            });
        });
        self._export_task = Some(task);
    }

    pub(super) fn toggle_active_session_logging(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(view) = self.active_pane_view() else {
            return;
        };
        if view.read(cx).is_logging() {
            view.update(cx, |v, cx| {
                let _ = v.stop_session_log(cx);
            });
            cx.notify();
            return;
        }

        let default_dir = dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let default_name = format!("fjord-live-{unix_secs}.log");
        let receiver = cx.prompt_for_new_path(&default_dir, Some(&default_name));
        let log_timestamps = self.config.session_log_timestamps;
        let weak_view = view.downgrade();
        let task = window.spawn(cx, async move |cx| {
            let Ok(Ok(Some(dest_path))) = receiver.await else {
                return;
            };
            let _ = cx.update(|_window, cx| {
                if let Some(target) = weak_view.upgrade() {
                    let res = target.update(cx, |v, cx| {
                        v.start_session_log(dest_path.clone(), log_timestamps, cx)
                    });
                    if let Err(err) = res {
                        let display_path = crate::diagnostics::shorten_path_for_debug(&dest_path);
                        warn!(path = %display_path, "Failed to start session logging: {err}");
                        target.update(cx, |v, cx| {
                            v.show_toast(format!("Log failed: {err}"), cx);
                        });
                    }
                }
            });
        });
        self._export_task = Some(task);
    }

    pub(super) fn handle_terminal_notification(&mut self, note: &TerminalNotification, window: &Window) {
        if !self.config.desktop_notifications || window.is_window_active() {
            return;
        }
        let now = Instant::now();
        if let Some(prev) = self.last_notification_at
            && now.saturating_duration_since(prev) < Duration::from_secs(2)
        {
            return;
        }
        self.last_notification_at = Some(now);

        let raw_title = note
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        // Always prefix OS notifications with "Fjord" so untrusted remote OSC 9/777/99
        // sequences cannot impersonate macOS/Windows system or password-manager alerts.
        let title = match raw_title {
            Some(t) => format!("Fjord · {t}"),
            None => "Fjord".to_string(),
        };
        let body = note.body.clone();
        send_desktop_notification(title, body);
    }

    pub(super) fn start_rename_active_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let tab_id = tab.id;
            self.start_rename_tab(tab_id, window, cx);
        }
    }

    pub(super) fn start_rename_tab(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        if tab.is_settings() || tab.is_connections() {
            return;
        }
        let initial = tab
            .custom_title
            .clone()
            .or_else(|| tab.active_view().map(|v| v.read(cx).default_tab_title().to_string()))
            .unwrap_or_default();
        self.tab_context_menu = None;
        let field = TextFieldState::with_text(initial);
        field.select_all();
        self.renaming_tab = Some((tab_id, field));
        self.rename_focus_handle.focus(window, cx);
        cx.notify();
    }

    pub(super) fn cancel_rename_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.renaming_tab.take().is_some() {
            self.focus_active_terminal(window, cx);
            cx.notify();
        }
    }

    pub(super) fn duplicate_tab_by_id(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        if tab.is_special() {
            return;
        }
        let ssh_cfg = tab
            .active_view()
            .and_then(|v| v.read(cx).ssh_config().cloned());
        let local_cwd = tab
            .active_view()
            .and_then(|v| v.read(cx).current_working_dir());
        let custom_title = tab.custom_title.clone();
        let color_tag = tab.color_tag.clone();

        if let Some(cfg) = ssh_cfg {
            self.add_ssh_tab_styled(cfg, custom_title, color_tag, window, cx);
        } else {
            self.add_local_tab_in(local_cwd, window, cx);
        }
    }

    pub(super) fn close_other_tabs(&mut self, keep_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let ids_to_close: Vec<Uuid> = self
            .tabs
            .iter()
            .filter(|t| t.id != keep_id)
            .map(|t| t.id)
            .collect();
        self.confirm_and_close_tabs(ids_to_close, "Close other tabs?", window, cx);
    }

    pub(super) fn close_tabs_to_right(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let ids_to_close: Vec<Uuid> = self
            .tabs
            .iter()
            .skip(idx + 1)
            .map(|t| t.id)
            .collect();
        self.confirm_and_close_tabs(ids_to_close, "Close tabs to the right?", window, cx);
    }

    fn confirm_and_close_tabs(
        &mut self,
        ids_to_close: Vec<Uuid>,
        prompt_title: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if ids_to_close.is_empty() {
            return;
        }
        let mut active_sessions = 0usize;
        let mut active_sftp_transfers = 0usize;
        let confirm_always = self.config.confirm_quit_always;
        for id in &ids_to_close {
            let Some(tab) = self.tabs.iter().find(|t| t.id == *id) else {
                continue;
            };
            if let Some(sftp) = &tab.sftp {
                active_sftp_transfers += sftp.view.read(cx).active_transfer_count();
            }
            tab.for_each_view(&mut |view| {
                let v = view.read(cx);
                if v.is_exited() {
                    return;
                }
                if confirm_always || v.kind() == SessionKind::Ssh || v.is_busy() {
                    active_sessions += 1;
                }
            });
        }

        let needs_confirm =
            active_sftp_transfers > 0 || (self.config.confirm_before_quit && active_sessions > 0);
        if !needs_confirm {
            for id in ids_to_close {
                if let Some(idx) = self.tabs.iter().position(|t| t.id == id) {
                    self.close_tab_at_inner(idx, true, true, window, cx);
                }
            }
            return;
        }

        let tab_count = ids_to_close.len();
        let detail = match (active_sessions, active_sftp_transfers) {
            (s, t) if s > 0 && t > 0 => format!(
                "{tab_count} tab{} will be closed, ending {s} active session{} and cancelling {t} running SFTP transfer{}.",
                if tab_count == 1 { "" } else { "s" },
                if s == 1 { "" } else { "s" },
                if t == 1 { "" } else { "s" },
            ),
            (_, t) if t > 0 => format!(
                "{tab_count} tab{} will be closed, cancelling {t} running SFTP transfer{}.",
                if tab_count == 1 { "" } else { "s" },
                if t == 1 { "" } else { "s" },
            ),
            (s, _) => format!(
                "{tab_count} tab{} will be closed, ending {s} active session{}.",
                if tab_count == 1 { "" } else { "s" },
                if s == 1 { "" } else { "s" },
            ),
        };
        let rx = window.prompt(
            PromptLevel::Warning,
            prompt_title,
            Some(&detail),
            &[
                PromptButton::ok("Close Tabs"),
                PromptButton::cancel("Cancel"),
            ],
            cx,
        );
        cx.spawn_in(window, async move |weak, cx| {
            let answer = rx.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                if matches!(answer, Ok(0)) {
                    for id in ids_to_close {
                        if let Some(idx) = this.tabs.iter().position(|t| t.id == id) {
                            this.close_tab_at_inner(idx, true, true, window, cx);
                        }
                    }
                } else {
                    this.focus_active_terminal(window, cx);
                }
            });
        })
        .detach();
    }

    pub(super) fn commit_rename_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((tab_id, field)) = self.renaming_tab.take() {
            let raw = field.text();
            let trimmed = raw.trim().to_string();
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.custom_title = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.chars().take(64).collect())
                };
            }
            self.sync_window_title(window, cx);
            self.focus_active_terminal(window, cx);
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    pub(super) fn on_rename_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        match key {
            "enter" => {
                self.commit_rename_tab(window, cx);
                cx.stop_propagation();
                return;
            }
            "escape" => {
                self.cancel_rename_tab(window, cx);
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if let Some((_, field)) = &self.renaming_tab {
            let field = field.clone();
            let outcome = field.handle_key_down(event, false, cx);
            if outcome.handled {
                if outcome.text_changed && field.text().chars().count() > 64 {
                    let truncated: String = field.text().chars().take(64).collect();
                    field.set_text(truncated);
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }

    pub(super) fn move_tab_by(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.tabs.len() <= 1 {
            return;
        }
        let target = (self.active_tab as isize + delta).clamp(0, self.tabs.len() as isize - 1) as usize;
        if target != self.active_tab {
            self.tabs.swap(self.active_tab, target);
            self.active_tab = target;
            cx.notify();
        }
    }

    pub(super) fn reorder_tab_to(&mut self, dragged_id: Uuid, target_idx: usize, cx: &mut Context<Self>) {
        let Some(from_idx) = self.tabs.iter().position(|t| t.id == dragged_id) else {
            return;
        };
        if from_idx == target_idx || target_idx >= self.tabs.len() {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let tab = self.tabs.remove(from_idx);
        self.tabs.insert(target_idx, tab);
        if let Some(aid) = active_id
            && let Some(new_active) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = new_active;
        }
        cx.notify();
    }

    /// Re-bind every leaf pane's `TerminalViewEvent` subscription and broadcast flag to `tab_id`
    /// after moving a pane or subtree into another tab.
    fn rebind_subtree_tab(
        &self,
        tab_id: Uuid,
        broadcast: bool,
        node: &mut PaneNode<PaneEntry>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        node.for_each_leaf_mut(&mut |leaf_id, entry| {
            entry.view.update(cx, |v, _| v.set_broadcast_enabled(broadcast));
            entry._subscription = self.subscribe_pane(tab_id, leaf_id, &entry.view, window, cx);
        });
    }

    /// Rearrange or swap two panes inside the same tab without restarting either session.
    pub(super) fn move_pane_within_tab(
        &mut self,
        tab_id: Uuid,
        src_pane_id: Uuid,
        dst_pane_id: Uuid,
        zone: PaneDropZone,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if src_pane_id == dst_pane_id {
            return;
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let Some(mut root) = self.tabs[tab_idx].root.take() else {
            return;
        };

        let changed = if zone == PaneDropZone::Center {
            root.swap_leaves(src_pane_id, dst_pane_id)
        } else {
            let (remaining, taken, _next_focus) = root.take_pane(src_pane_id);
            match (remaining, taken) {
                (Some(rem), Some(entry)) => {
                    let (updated, inserted) =
                        rem.insert_subtree(dst_pane_id, zone, PaneNode::new_leaf(src_pane_id, entry));
                    root = updated;
                    inserted
                }
                (Some(rem), None) => {
                    root = rem;
                    false
                }
                (None, Some(entry)) => {
                    root = PaneNode::new_leaf(src_pane_id, entry);
                    false
                }
                (None, None) => return,
            }
        };

        let focus_view = root.find(src_pane_id).map(|e| e.view.clone());
        self.tabs[tab_idx].root = Some(root);
        if changed {
            self.tabs[tab_idx].active_pane = src_pane_id;
            self.tabs[tab_idx].zoomed_pane = None;
            if let Some(view) = focus_view {
                view.update(cx, |v, cx| v.focus(window, cx));
            }
            self.sync_window_title(window, cx);
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    /// Move a single pane from `src_tab_id` into another terminal tab `dst_tab_id` (as a vertical
    /// split beside its active pane). Closes `src_tab_id` if that was its only pane.
    pub(super) fn move_pane_to_tab(
        &mut self,
        src_tab_id: Uuid,
        pane_id: Uuid,
        dst_tab_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if src_tab_id == dst_tab_id {
            return;
        }
        let Some(src_idx) = self.tabs.iter().position(|t| t.id == src_tab_id) else {
            return;
        };
        if !self
            .tabs
            .iter()
            .any(|t| t.id == dst_tab_id && !t.is_special() && t.root.is_some())
        {
            return;
        }
        let Some(src_root) = self.tabs[src_idx].root.take() else {
            return;
        };
        let (remaining, taken, next_focus) = src_root.take_pane(pane_id);
        let Some(entry) = taken else {
            self.tabs[src_idx].root = remaining;
            return;
        };

        match remaining {
            Some(rem) => {
                let rem_count = rem.pane_count();
                let focus_id = next_focus.unwrap_or_else(|| rem.first_leaf_id());
                let src_tab = &mut self.tabs[src_idx];
                src_tab.root = Some(rem);
                src_tab.active_pane = focus_id;
                if src_tab.zoomed_pane == Some(pane_id) || rem_count <= 1 {
                    src_tab.zoomed_pane = None;
                }
                if rem_count <= 1 && src_tab.broadcast_input {
                    src_tab.broadcast_input = false;
                    src_tab.for_each_view(&mut |v| {
                        v.update(cx, |view, _| view.set_broadcast_enabled(false));
                    });
                }
            }
            None => {
                self.tabs.remove(src_idx);
                if self
                    .renaming_tab
                    .as_ref()
                    .is_some_and(|(id, _)| *id == src_tab_id)
                {
                    self.renaming_tab = None;
                }
                if self
                    .tab_context_menu
                    .as_ref()
                    .is_some_and(|(id, _)| *id == src_tab_id)
                {
                    self.tab_context_menu = None;
                }
            }
        }

        let Some(dst_idx) = self.tabs.iter().position(|t| t.id == dst_tab_id) else {
            return;
        };
        let broadcast = self.tabs[dst_idx].broadcast_input;
        let mut incoming = PaneNode::new_leaf(pane_id, entry);
        self.rebind_subtree_tab(dst_tab_id, broadcast, &mut incoming, window, cx);

        let dst_target_pane = self.tabs[dst_idx].active_pane;
        if let Some(dst_root) = self.tabs[dst_idx].root.take() {
            let (merged, _) = dst_root.insert_subtree(dst_target_pane, PaneDropZone::Right, incoming);
            let focus_view = merged.find(pane_id).map(|e| e.view.clone());
            self.tabs[dst_idx].root = Some(merged);
            self.tabs[dst_idx].active_pane = pane_id;
            self.tabs[dst_idx].zoomed_pane = None;
            self.active_tab = dst_idx;
            if let Some(view) = focus_view {
                view.update(cx, |v, cx| v.focus(window, cx));
            }
        }
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    /// Pop a pane out of a multi-pane split tab into its own standalone tab.
    pub(super) fn detach_pane_to_new_tab(
        &mut self,
        src_tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(src_idx) = self.tabs.iter().position(|t| t.id == src_tab_id) else {
            return;
        };
        if self.tabs[src_idx].pane_count() <= 1 {
            return;
        }
        let Some(src_root) = self.tabs[src_idx].root.take() else {
            return;
        };
        let (remaining, taken, next_focus) = src_root.take_pane(pane_id);
        let Some(entry) = taken else {
            self.tabs[src_idx].root = remaining;
            return;
        };
        if let Some(rem) = remaining {
            let rem_count = rem.pane_count();
            let focus_id = next_focus.unwrap_or_else(|| rem.first_leaf_id());
            let src_tab = &mut self.tabs[src_idx];
            src_tab.root = Some(rem);
            src_tab.active_pane = focus_id;
            if src_tab.zoomed_pane == Some(pane_id) || rem_count <= 1 {
                src_tab.zoomed_pane = None;
            }
            if rem_count <= 1 && src_tab.broadcast_input {
                src_tab.broadcast_input = false;
                src_tab.for_each_view(&mut |v| {
                    v.update(cx, |view, _| view.set_broadcast_enabled(false));
                });
            }
        }

        let new_tab_id = Uuid::new_v4();
        let focus_view = entry.view.clone();
        let mut new_root = PaneNode::new_leaf(pane_id, entry);
        self.rebind_subtree_tab(new_tab_id, false, &mut new_root, window, cx);
        self.tabs.push(Tab {
            id: new_tab_id,
            root: Some(new_root),
            settings: None,
            sftp: None,
            connections: None,
            active_pane: pane_id,
            custom_title: None,
            color_tag: None,
            zoomed_pane: None,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            has_been_viewed: true,
            last_deactivated_at: None,
            finished_command: None,
            progress: ProgressState::None,
        });
        self.active_tab = self.tabs.len() - 1;
        focus_view.update(cx, |v, cx| v.focus(window, cx));
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    /// Dock an entire terminal tab `src_tab_id` into a specific pane of `dst_tab_id` along `zone`.
    pub(super) fn dock_tab_into_pane(
        &mut self,
        src_tab_id: Uuid,
        dst_tab_id: Uuid,
        dst_pane_id: Uuid,
        zone: PaneDropZone,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if src_tab_id == dst_tab_id {
            return;
        }
        let Some(src_idx) = self
            .tabs
            .iter()
            .position(|t| t.id == src_tab_id && !t.is_special() && t.root.is_some())
        else {
            return;
        };
        if !self.tabs.iter().any(|t| {
            t.id == dst_tab_id
                && !t.is_special()
                && t.root.as_ref().is_some_and(|r| r.find(dst_pane_id).is_some())
        }) {
            return;
        }

        let src_tab = self.tabs.remove(src_idx);
        let Some(mut src_root) = src_tab.root else {
            return;
        };
        let src_focus_pane = src_tab.active_pane;
        if self
            .renaming_tab
            .as_ref()
            .is_some_and(|(id, _)| *id == src_tab_id)
        {
            self.renaming_tab = None;
        }
        if self
            .tab_context_menu
            .as_ref()
            .is_some_and(|(id, _)| *id == src_tab_id)
        {
            self.tab_context_menu = None;
        }

        let Some(dst_idx) = self.tabs.iter().position(|t| t.id == dst_tab_id) else {
            return;
        };
        let broadcast = self.tabs[dst_idx].broadcast_input;
        self.rebind_subtree_tab(dst_tab_id, broadcast, &mut src_root, window, cx);

        if let Some(dst_root) = self.tabs[dst_idx].root.take() {
            let (merged, _) = dst_root.insert_subtree(dst_pane_id, zone, src_root);
            let focus_id = if merged.find(src_focus_pane).is_some() {
                src_focus_pane
            } else {
                merged.first_leaf_id()
            };
            let focus_view = merged.find(focus_id).map(|e| e.view.clone());
            self.tabs[dst_idx].root = Some(merged);
            self.tabs[dst_idx].active_pane = focus_id;
            self.tabs[dst_idx].zoomed_pane = None;
            self.active_tab = dst_idx;
            if let Some(view) = focus_view {
                view.update(cx, |v, cx| v.focus(window, cx));
            }
        }
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

}

/// Start a private (`0o600`), timestamped SSH session log under `<logs_dir>/sessions/`.
pub(super) fn start_auto_ssh_session_log(
    view: &Entity<TerminalView>,
    hostname: &str,
    timestamps: bool,
    cx: &mut Context<Workspace>,
) {
    let sessions_dir = crate::diagnostics::logs_dir().join("sessions");
    if crate::diagnostics::ensure_private_dir(&sessions_dir).is_err() {
        return;
    }
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (ts, _) = crate::diagnostics::utc_timestamp_strings(unix_secs);
    let safe_host: String = hostname
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let prefix = if safe_host.is_empty() {
        "ssh"
    } else {
        safe_host.as_str()
    };
    let log_path = sessions_dir.join(format!("{prefix}-{ts}.log"));
    let res = view.update(cx, |v, cx| v.start_session_log(log_path, timestamps, cx));
    if let Err(err) = res {
        warn!("Could not auto-start SSH session log: {err}");
    }
}
