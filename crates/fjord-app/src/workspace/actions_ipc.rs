//! Local IPC command dispatch and GPUI keyboard action handlers.

use super::*;

impl Workspace {
    pub(crate) fn handle_ipc_envelope(
        &mut self,
        envelope: crate::ipc::IpcEnvelope,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(reply) = envelope.reply {
            let result = self.handle_mcp_session_ipc(envelope.dispatched, window, cx);
            let _ = reply.send(result);
            return;
        }
        self.handle_ipc_command(envelope.dispatched, window, cx);
    }

    fn handle_mcp_session_ipc(
        &mut self,
        dispatched: DispatchedCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<serde_json::Value, String> {
        if dispatched.origin != CommandOrigin::Cli {
            return Err("MCP session control is restricted to local CLI/MCP origin".to_string());
        }
        if !self.config.mcp_session_control_enabled {
            return Err(
                "MCP terminal & pane control is disabled. Enable it in Settings → Appearance → MCP Live Customization Server."
                    .to_string(),
            );
        }
        if self.has_blocking_modal() {
            return Err(
                "Cannot access terminal sessions while a setup or authentication modal is active."
                    .to_string(),
            );
        }

        match dispatched.command {
            IpcCommand::McpListWorkspace => {
                let mut tabs_json = Vec::with_capacity(self.tabs.len());
                for (idx, tab) in self.tabs.iter().enumerate() {
                    let mut panes_json = Vec::new();
                    if let Some(root) = &tab.root {
                        root.for_each_leaf(&mut |pane_id, entry| {
                            let v = entry.view.read(cx);
                            let kind = match v.kind() {
                                SessionKind::Ssh => "ssh",
                                SessionKind::Local => "local",
                            };
                            let cwd = v
                                .current_working_dir()
                                .map(|p| crate::diagnostics::shorten_path_for_debug(&p));
                            panes_json.push(serde_json::json!({
                                "pane_id": pane_id.to_string(),
                                "title": v.default_tab_title(),
                                "kind": kind,
                                "is_active": idx == self.active_tab && tab.active_pane == pane_id,
                                "is_busy": v.is_busy(),
                                "is_exited": v.is_exited(),
                                "uptime_secs": v.session_elapsed().as_secs(),
                                "cwd": cwd,
                                "mcp_approved": self.mcp_approved_panes.contains(&pane_id),
                            }));
                        });
                    }
                    tabs_json.push(serde_json::json!({
                        "tab_id": tab.id.to_string(),
                        "index": idx,
                        "is_active": idx == self.active_tab,
                        "custom_title": tab.custom_title,
                        "panes": panes_json,
                    }));
                }
                Ok(serde_json::json!({
                    "active_tab": self.active_tab,
                    "tabs": tabs_json,
                }))
            }
            IpcCommand::McpCreateTab { cwd } => {
                self.overlay = None;
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                self.add_local_tab_in(dir, window, cx);
                let tab = self
                    .tabs
                    .get(self.active_tab)
                    .ok_or_else(|| "Failed to create terminal tab".to_string())?;
                let pane_id = tab.active_pane;
                self.mcp_approved_panes.insert(pane_id);
                cx.notify();
                Ok(serde_json::json!({
                    "tab_id": tab.id.to_string(),
                    "tab_index": self.active_tab,
                    "pane_id": pane_id.to_string(),
                    "mcp_approved": true,
                }))
            }
            IpcCommand::McpSplitPane { direction, cwd } => {
                self.overlay = None;
                let axis = match direction {
                    SplitDirection::Right => SplitAxis::Vertical,
                    SplitDirection::Down => SplitAxis::Horizontal,
                };
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                self.split_active_pane_local_in(axis, dir, window, cx);
                let tab = self
                    .tabs
                    .get(self.active_tab)
                    .ok_or_else(|| "No active tab to split".to_string())?;
                let pane_id = tab.active_pane;
                self.mcp_approved_panes.insert(pane_id);
                cx.notify();
                Ok(serde_json::json!({
                    "tab_id": tab.id.to_string(),
                    "tab_index": self.active_tab,
                    "pane_id": pane_id.to_string(),
                    "mcp_approved": true,
                }))
            }
            IpcCommand::McpFocusPane { pane_id } => {
                let target = Uuid::parse_str(pane_id.trim())
                    .map_err(|_| "Invalid `pane_id` UUID".to_string())?;
                let found = self.tabs.iter().find_map(|tab| {
                    tab.root
                        .as_ref()
                        .and_then(|r| r.find(target))
                        .map(|_| tab.id)
                });
                let Some(tab_id) = found else {
                    return Err(format!("Pane `{pane_id}` not found"));
                };
                self.focus_pane_by_id(tab_id, target, window, cx);
                self.focus_active_terminal(window, cx);
                Ok(serde_json::json!({
                    "focused": true,
                    "tab_id": tab_id.to_string(),
                    "pane_id": target.to_string(),
                }))
            }
            IpcCommand::McpReadPane { pane_id, max_lines } => {
                let (target_id, view) = self.resolve_mcp_target_pane(pane_id.as_deref())?;
                let (title, kind, is_exited) = {
                    let v = view.read(cx);
                    (
                        v.default_tab_title().to_string(),
                        match v.kind() {
                            SessionKind::Ssh => "ssh".to_string(),
                            SessionKind::Local => "local".to_string(),
                        },
                        v.is_exited(),
                    )
                };
                if !self.mcp_approved_panes.contains(&target_id) {
                    self.pending_mcp_approval = Some(PendingMcpApproval {
                        pane_id: target_id,
                        pane_title: title.clone(),
                        pane_kind: kind.clone(),
                        requested_action: "read terminal output".to_string(),
                    });
                    cx.notify();
                    return Ok(serde_json::json!({
                        "status": "approval_required",
                        "pane_id": target_id.to_string(),
                        "title": title,
                        "kind": kind,
                        "message": "Per-session approval banner shown in Fjord. Ask the user to click 'Approve Session' and retry.",
                    }));
                }
                let limit = usize::from(max_lines.unwrap_or(100).clamp(1, 500));
                let full_text = view.read(cx).export_scrollback_text();
                let all_lines: Vec<&str> = full_text.lines().collect();
                let start = all_lines.len().saturating_sub(limit);
                let tail: Vec<String> = all_lines[start..]
                    .iter()
                    .map(|l| fjord_ssh::sanitize_terminal_text(l))
                    .collect();
                Ok(serde_json::json!({
                    "status": "ok",
                    "pane_id": target_id.to_string(),
                    "title": title,
                    "kind": kind,
                    "is_exited": is_exited,
                    "line_count": tail.len(),
                    "lines": tail,
                }))
            }
            IpcCommand::McpSendInput {
                pane_id,
                text,
                press_enter,
            } => {
                let (target_id, view) = self.resolve_mcp_target_pane(pane_id.as_deref())?;
                let (title, kind, is_exited) = {
                    let v = view.read(cx);
                    (
                        v.default_tab_title().to_string(),
                        match v.kind() {
                            SessionKind::Ssh => "ssh".to_string(),
                            SessionKind::Local => "local".to_string(),
                        },
                        v.is_exited(),
                    )
                };
                if !self.mcp_approved_panes.contains(&target_id) {
                    self.pending_mcp_approval = Some(PendingMcpApproval {
                        pane_id: target_id,
                        pane_title: title.clone(),
                        pane_kind: kind.clone(),
                        requested_action: "send terminal input".to_string(),
                    });
                    cx.notify();
                    return Ok(serde_json::json!({
                        "status": "approval_required",
                        "pane_id": target_id.to_string(),
                        "title": title,
                        "kind": kind,
                        "message": "Per-session approval banner shown in Fjord. Ask the user to click 'Approve Session' and retry.",
                    }));
                }
                if is_exited {
                    return Err("Target terminal session has exited".to_string());
                }
                let mut payload = text.into_bytes();
                if press_enter {
                    payload.push(b'\r');
                }
                let byte_len = payload.len();
                view.read(cx).write_broadcast_bytes(&payload);
                Ok(serde_json::json!({
                    "status": "sent",
                    "pane_id": target_id.to_string(),
                    "bytes": byte_len,
                }))
            }
            _ => Err("Unsupported query command".to_string()),
        }
    }

    fn resolve_mcp_target_pane(
        &self,
        pane_id: Option<&str>,
    ) -> Result<(Uuid, Entity<TerminalView>), String> {
        if let Some(raw) = pane_id {
            let target = Uuid::parse_str(raw.trim())
                .map_err(|_| "Invalid `pane_id` UUID".to_string())?;
            for tab in &self.tabs {
                if let Some(root) = &tab.root
                    && let Some(entry) = root.find(target)
                {
                    return Ok((target, entry.view.clone()));
                }
            }
            return Err(format!("Pane `{raw}` not found"));
        }
        let tab = self
            .tabs
            .get(self.active_tab)
            .ok_or_else(|| "No active tab".to_string())?;
        let root = tab
            .root
            .as_ref()
            .ok_or_else(|| "Active tab is not a terminal tab".to_string())?;
        let entry = root
            .find(tab.active_pane)
            .ok_or_else(|| "Active pane not found".to_string())?;
        Ok((tab.active_pane, entry.view.clone()))
    }

    pub(crate) fn handle_ipc_command(
        &mut self,
        dispatched: DispatchedCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Local hot-reload updates all open windows in place without stealing focus from an
        // external chat/editor window, and is never accepted from untrusted `fjord://` URLs.
        if dispatched.command == IpcCommand::ReloadConfig {
            if dispatched.origin != CommandOrigin::Cli {
                warn!("Rejected ReloadConfig request from non-CLI origin");
                return;
            }
            self.reload_config_and_themes_all_windows(window, cx);
            return;
        }

        cx.activate(true);
        window.activate_window();

        if self.setup_screen.is_some() || self.mfa_modal.is_some() {
            warn!("Ignoring IPC command while setup or authentication modal is active");
            return;
        }

        // Untrusted external `fjord://` URLs must be explicitly confirmed before initiating SSH/SFTP
        // connections or spawning local shells.
        if dispatched.origin == CommandOrigin::ExternalUrl {
            let confirmation_detail = match &dispatched.command {
                IpcCommand::Ssh { target, .. } => {
                    let safe = fjord_ssh::sanitize_terminal_text(target);
                    let resolved = self.resolve_ipc_ssh_config(target, cx).ok();
                    let resolved_note = resolved
                        .as_ref()
                        .map(|cfg| fjord_ssh::sanitize_terminal_text(&cfg.display_target()))
                        .filter(|dest| !dest.eq_ignore_ascii_case(&safe))
                        .map(|dest| format!(" ({dest})"))
                        .unwrap_or_default();
                    let agent_note = resolved
                        .as_ref()
                        .filter(|cfg| cfg.forward_agent)
                        .map(|_| "\n\nWarning: SSH Agent Forwarding (ForwardAgent) is enabled for this host.")
                        .unwrap_or("");
                    Some(format!(
                        "An external link requested an SSH connection to:\n\n{safe}{resolved_note}{agent_note}"
                    ))
                }
                IpcCommand::Sftp { target } => {
                    let safe = fjord_ssh::sanitize_terminal_text(target);
                    let resolved_note = self
                        .resolve_ipc_ssh_config(target, cx)
                        .ok()
                        .map(|cfg| fjord_ssh::sanitize_terminal_text(&cfg.display_target()))
                        .filter(|dest| !dest.eq_ignore_ascii_case(&safe))
                        .map(|dest| format!(" ({dest})"))
                        .unwrap_or_default();
                    Some(format!(
                        "An external link requested an SFTP connection to:\n\n{safe}{resolved_note}"
                    ))
                }
                IpcCommand::NewTab { cwd: Some(dir) } | IpcCommand::Split { cwd: Some(dir), .. } => {
                    let Some(canon) = resolve_existing_cwd(dir.as_str()) else {
                        warn!("Rejected external fjord:// request with invalid or non-existent directory");
                        return;
                    };
                    let safe = fjord_ssh::sanitize_terminal_text(&canon.display().to_string());
                    Some(format!(
                        "An external link requested opening a local shell in:\n\n{safe}"
                    ))
                }
                IpcCommand::NewTab { cwd: None } | IpcCommand::Split { cwd: None, .. } => Some(
                    "An external link requested opening a new local terminal shell.".to_string(),
                ),
                IpcCommand::Focus
                | IpcCommand::ReloadConfig
                | IpcCommand::McpListWorkspace
                | IpcCommand::McpCreateTab { .. }
                | IpcCommand::McpSplitPane { .. }
                | IpcCommand::McpFocusPane { .. }
                | IpcCommand::McpReadPane { .. }
                | IpcCommand::McpSendInput { .. } => None,
            };

            if let Some(detail) = confirmation_detail {
                let cmd = dispatched.command;
                // Place Cancel as the primary default (Return/Escape) button so a focus-stealing
                // external link can never be accidentally approved mid-keystroke.
                let prompt = window.prompt(
                    PromptLevel::Warning,
                    "Allow external fjord:// request?",
                    Some(&detail),
                    &[PromptButton::cancel("Cancel"), PromptButton::ok("Allow")],
                    cx,
                );
                cx.spawn_in(window, async move |weak, cx| {
                    if matches!(prompt.await, Ok(1)) {
                        let _ = weak.update_in(cx, |this, window, cx| {
                            this.execute_ipc_command(cmd, window, cx);
                        });
                    }
                })
                .detach();
                return;
            }
        }

        self.execute_ipc_command(dispatched.command, window, cx);
    }

    pub(super) fn execute_ipc_command(
        &mut self,
        cmd: IpcCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match cmd {
            IpcCommand::Focus
            | IpcCommand::ReloadConfig
            | IpcCommand::McpListWorkspace
            | IpcCommand::McpCreateTab { .. }
            | IpcCommand::McpSplitPane { .. }
            | IpcCommand::McpFocusPane { .. }
            | IpcCommand::McpReadPane { .. }
            | IpcCommand::McpSendInput { .. } => {}
            IpcCommand::NewTab { cwd } => {
                self.overlay = None;
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                if cwd.is_some() && dir.is_none() {
                    warn!("IPC `tab` ignored non-existent or invalid working directory");
                }
                self.add_local_tab_in(dir, window, cx);
            }
            IpcCommand::Split { direction, cwd } => {
                self.overlay = None;
                let axis = match direction {
                    SplitDirection::Right => SplitAxis::Vertical,
                    SplitDirection::Down => SplitAxis::Horizontal,
                };
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                if cwd.is_some() && dir.is_none() {
                    warn!("IPC `split` ignored non-existent or invalid working directory");
                }
                self.split_active_pane_local_in(axis, dir, window, cx);
            }
            IpcCommand::Ssh { target, split } => {
                self.overlay = None;
                match self.resolve_ipc_ssh_config(&target, cx) {
                    Ok(ssh_cfg) => match split {
                        Some(SplitDirection::Right) => {
                            self.split_active_pane_ssh(SplitAxis::Vertical, ssh_cfg, window, cx);
                        }
                        Some(SplitDirection::Down) => {
                            self.split_active_pane_ssh(SplitAxis::Horizontal, ssh_cfg, window, cx);
                        }
                        None => self.add_ssh_tab(ssh_cfg, window, cx),
                    },
                    Err(err) => {
                        warn!("IPC SSH command failed to resolve target: {err}");
                    }
                }
            }
            IpcCommand::Sftp { target } => match self.resolve_ipc_ssh_config(&target, cx) {
                Ok(ssh_cfg) => self.open_sftp_for_config(ssh_cfg, None, window, cx),
                Err(err) => {
                    warn!("IPC SFTP command failed to resolve target: {err}");
                }
            },
        }
    }

    /// Live-reload config, custom color schemes, keybindings, and declarative UI layout across
    /// every open Fjord window (used by `fjord reload` and `fjord mcp`).
    pub(crate) fn reload_config_and_themes_all_windows(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let fresh_config = LocalAppConfig::load();
        let fresh_schemes = load_all_color_schemes_for(&fresh_config.vault_dir);
        let fresh_mods = crate::ui_mods::ModRegistry::load_for_vault(&fresh_config.vault_dir);
        crate::actions::bind_keys_with_overrides(cx, &fresh_config.keybindings);

        self.config = fresh_config.clone();
        self.schemes = fresh_schemes.clone();
        self.mod_registry = fresh_mods;
        self.apply_config_to_views(window, cx);
        self.sync_mod_animation_loop(window, cx);

        let origin_window_id = self.window_id;
        cx.defer(move |cx| {
            for handle in cx.windows() {
                if let Some(ws_handle) = handle.downcast::<Workspace>() {
                    let _ = ws_handle.update(cx, |ws, win, cx| {
                        if ws.window_id != origin_window_id {
                            ws.config = fresh_config.clone();
                            ws.schemes = fresh_schemes.clone();
                            ws.mod_registry =
                                crate::ui_mods::ModRegistry::load_for_vault(&fresh_config.vault_dir);
                            ws.apply_config_to_views(win, cx);
                            ws.sync_mod_animation_loop(win, cx);
                        }
                    });
                }
            }
        });
    }

    /// True while a high-priority modal (first-run setup, MFA challenge, or tab rename) owns
    /// keyboard focus and must block background tab/pane shortcuts.
    pub(super) fn has_blocking_modal(&self) -> bool {
        self.setup_screen.is_some() || self.mfa_modal.is_some() || self.renaming_tab.is_some()
    }

    /// True while any modal overlay or blocking dialog is open.
    pub(super) fn has_any_modal(&self) -> bool {
        self.has_blocking_modal() || self.overlay.is_some()
    }

    pub(super) fn on_open_connection_manager(
        &mut self,
        _: &OpenConnectionManager,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.has_blocking_modal() {
            return;
        }
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(Tab::is_connections)
        {
            self.close_connections_tab(true, window, cx);
        } else {
            self.open_connection_manager(window, cx);
        }
    }

    pub(super) fn on_new_tab(&mut self, _: &NewTab, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.add_local_tab(window, cx);
        }
    }

    pub(super) fn on_toggle_sidebar(&mut self, _: &ToggleSidebar, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_blocking_modal() {
            return;
        }
        self.sidebar_open = !self.sidebar_open;
        if self.sidebar_open {
            self.sidebar.update(cx, |sb, cx| sb.focus_search(window, cx));
        } else {
            self.sidebar.update(cx, |sb, _| sb.clear_sensitive_inputs());
            self.focus_active_terminal(window, cx);
        }
        self.sync_secure_keyboard_entry(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    pub(super) fn on_quick_connect(&mut self, _: &QuickConnect, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_blocking_modal() {
            return;
        }
        if matches!(self.overlay, Some(ActiveOverlay::QuickConnect { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_quick_connect(None, window, cx);
        }
    }

    pub(super) fn on_split_right(&mut self, _: &SplitRight, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.split_active_pane_local(SplitAxis::Vertical, window, cx);
        }
    }

    pub(super) fn on_split_down(&mut self, _: &SplitDown, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.split_active_pane_local(SplitAxis::Horizontal, window, cx);
        }
    }

    pub(super) fn on_split_right_ssh(
        &mut self,
        _: &SplitRightSsh,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_blocking_modal() {
            self.open_quick_connect(Some(SplitAxis::Vertical), window, cx);
        }
    }

    pub(super) fn on_focus_next_pane(
        &mut self,
        _: &FocusNextPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.cycle_pane(true, window, cx);
        }
    }

    pub(super) fn on_focus_prev_pane(
        &mut self,
        _: &FocusPrevPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.cycle_pane(false, window, cx);
        }
    }

    pub(super) fn on_find(&mut self, _: &Find, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal()
            && let Some(view) = self.active_pane_view()
        {
            view.update(cx, |v, cx| v.open_search(window, cx));
        }
    }

    pub(super) fn on_close_pane(&mut self, _: &ClosePane, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.close_active_pane(window, cx);
        }
    }

    pub(super) fn on_toggle_pane_zoom(
        &mut self,
        _: &TogglePaneZoom,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.toggle_pane_zoom(window, cx);
        }
    }

    pub(super) fn on_equalize_splits(
        &mut self,
        _: &EqualizeSplits,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.equalize_active_splits(window, cx);
        }
    }

    pub(super) fn on_reopen_closed_tab(
        &mut self,
        _: &ReopenClosedTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.reopen_closed_tab(window, cx);
        }
    }

    pub(super) fn on_toggle_broadcast_input(
        &mut self,
        _: &ToggleBroadcastInput,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.toggle_broadcast_input(cx);
        }
    }

    pub(super) fn on_rename_tab(&mut self, _: &RenameTab, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.start_rename_active_tab(window, cx);
        }
    }

    pub(super) fn on_move_tab_left(&mut self, _: &MoveTabLeft, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.move_tab_by(-1, cx);
            self.schedule_persist_window_state(window, cx);
        }
    }

    pub(super) fn on_move_tab_right(&mut self, _: &MoveTabRight, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() {
            self.move_tab_by(1, cx);
            self.schedule_persist_window_state(window, cx);
        }
    }

    pub(super) fn on_export_scrollback(
        &mut self,
        _: &ExportScrollback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.export_active_scrollback(window, cx);
        }
    }

    pub(super) fn on_toggle_session_logging(
        &mut self,
        _: &ToggleSessionLogging,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_any_modal() {
            self.toggle_active_session_logging(window, cx);
        }
    }

    pub(super) fn on_open_palette(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.has_blocking_modal() {
            return;
        }
        if matches!(self.overlay, Some(ActiveOverlay::CommandPalette { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_command_palette(window, cx);
        }
    }

    pub(super) fn on_open_settings(&mut self, _: &OpenSettings, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_blocking_modal() {
            return;
        }
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(Tab::is_settings)
        {
            self.close_settings_tab(true, window, cx);
        } else {
            self.open_settings(window, cx);
        }
    }

    pub(super) fn on_open_sftp(&mut self, _: &OpenSftp, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_blocking_modal() {
            self.open_sftp(window, cx);
        }
    }

    pub(super) fn on_open_tools(&mut self, _: &OpenTools, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_blocking_modal() {
            return;
        }
        if matches!(self.overlay, Some(ActiveOverlay::Tools { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_tools(window, cx);
        }
    }

    pub(super) fn on_import_ssh_config(
        &mut self,
        _: &ImportSshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.has_blocking_modal() {
            self.import_ssh_config(window, cx);
        }
    }

    pub(super) fn on_close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.mfa_modal.is_some() {
            return;
        }
        if self.renaming_tab.is_some() {
            self.cancel_rename_tab(window, cx);
            return;
        }
        if self.overlay.is_some() {
            self.close_overlay(window, cx);
            return;
        }
        // If the active tab has multiple split panes, Cmd+W closes the active pane first.
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.pane_count() > 1)
        {
            self.close_active_pane(window, cx);
        } else {
            self.close_tab_at(self.active_tab, true, window, cx);
        }
    }

    pub(super) fn on_split_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(drag) = self.split_drag {
            if event.pressed_button != Some(MouseButton::Left) {
                self.split_drag = None;
                return;
            }
            let current_pos = match drag.axis {
                SplitAxis::Vertical => f32::from(event.position.x),
                SplitAxis::Horizontal => f32::from(event.position.y),
            };
            let delta = current_pos - drag.start_pos;
            let new_ratio = drag.start_ratio + delta / drag.extent.max(100.0);
            if let Some(tab) = self.tabs.get_mut(self.active_tab)
                && let Some(root) = tab.root.as_mut()
                && root.set_ratio(drag.split_id, new_ratio)
            {
                cx.notify();
            }
            return;
        }

        if self.dock_drag.is_none() {
            return;
        }
        if event.pressed_button != Some(MouseButton::Left) {
            self.dock_drag = None;
            cx.notify();
            return;
        }

        let pos = event.position;
        let (became_or_is_active, source) = {
            let drag = self.dock_drag.as_mut().unwrap();
            drag.current_pos = pos;
            if !drag.active {
                let dx = f32::from(pos.x - drag.start_pos.x);
                let dy = f32::from(pos.y - drag.start_pos.y);
                if dx * dx + dy * dy >= 36.0 {
                    drag.active = true;
                }
            }
            (drag.active, drag.source.clone())
        };
        if !became_or_is_active {
            return;
        }

        let in_tab_bar = f32::from(pos.y) <= self.theme.titlebar_height + 12.0;
        let new_target = match source {
            DockDragSource::Tab {
                tab_id,
                is_terminal,
                ..
            } => {
                if in_tab_bar {
                    // Horizontal drag inside the tab bar reorders tabs when crossing a neighbor's
                    // midpoint (prevents jitter when neighboring tabs have different widths, and
                    // also handles fast drags past the first or last tab).
                    let hovered_idx = {
                        let bounds_map = self.tab_bounds.borrow();
                        let from_idx = self.tabs.iter().position(|t| t.id == tab_id);
                        from_idx.and_then(|from| {
                            if let Some(first) = self.tabs.first()
                                && from > 0
                                && let Some(b) = bounds_map.get(&first.id)
                                && pos.x <= b.origin.x + b.size.width * 0.5
                            {
                                return Some(0);
                            }
                            let last_idx = self.tabs.len().saturating_sub(1);
                            if let Some(last) = self.tabs.last()
                                && from < last_idx
                                && let Some(b) = bounds_map.get(&last.id)
                                && pos.x >= b.origin.x + b.size.width * 0.5
                            {
                                return Some(last_idx);
                            }
                            self.tabs.iter().enumerate().find_map(|(i, t)| {
                                if i == from {
                                    return None;
                                }
                                let b = bounds_map.get(&t.id)?;
                                if pos.x < b.origin.x || pos.x > b.origin.x + b.size.width {
                                    return None;
                                }
                                let mid_x = b.origin.x + b.size.width * 0.5;
                                let crossed = if i > from {
                                    pos.x >= mid_x
                                } else {
                                    pos.x <= mid_x
                                };
                                crossed.then_some(i)
                            })
                        })
                    };
                    if let Some(target_idx) = hovered_idx {
                        self.reorder_tab_to(tab_id, target_idx, cx);
                        // Invalidate pre-swap tab bounds until the next prepaint refreshes them
                        // so rapid mouse-move events before vsync cannot bounce the tab back.
                        self.tab_bounds.borrow_mut().clear();
                    }
                    None
                } else if is_terminal {
                    // Dragging a terminal tab down over the active tab's panes docks it as a split!
                    self.resolve_pane_drop_target(pos, Some(tab_id), None, false)
                } else {
                    None
                }
            }
            DockDragSource::Pane {
                tab_id, pane_id, ..
            } => {
                if in_tab_bar {
                    let (hovered_other_tab, hovered_own_tab) = {
                        let bounds_map = self.tab_bounds.borrow();
                        let mut other = None;
                        let mut own = false;
                        for t in &self.tabs {
                            let Some(b) = bounds_map.get(&t.id) else {
                                continue;
                            };
                            if pos.x >= b.origin.x && pos.x <= b.origin.x + b.size.width {
                                if t.id == tab_id {
                                    own = true;
                                } else if !t.is_special() && t.root.is_some() {
                                    other = Some(t.id);
                                }
                                break;
                            }
                        }
                        (other, own)
                    };
                    if let Some(dst_tab_id) = hovered_other_tab {
                        Some(DockDropTarget::TabPill { tab_id: dst_tab_id })
                    } else if !hovered_own_tab
                        && self
                            .tabs
                            .iter()
                            .find(|t| t.id == tab_id)
                            .is_some_and(|t| t.pane_count() > 1)
                    {
                        Some(DockDropTarget::NewTab)
                    } else {
                        None
                    }
                } else {
                    self.resolve_pane_drop_target(pos, None, Some(pane_id), true)
                }
            }
        };

        if let Some(drag) = self.dock_drag.as_mut() {
            drag.target = new_target;
        }
        cx.notify();
    }

    fn resolve_pane_drop_target(
        &self,
        pos: gpui::Point<Pixels>,
        exclude_tab_id: Option<Uuid>,
        exclude_pane_id: Option<Uuid>,
        allow_center: bool,
    ) -> Option<DockDropTarget> {
        let active_tab = self.tabs.get(self.active_tab)?;
        if active_tab.is_special() || active_tab.root.is_none() {
            return None;
        }
        if exclude_tab_id == Some(active_tab.id) {
            return None;
        }
        let bounds_map = self.pane_bounds.borrow();
        for (&pane_id, &b) in bounds_map.iter() {
            if exclude_pane_id == Some(pane_id) {
                continue;
            }
            let x0 = f32::from(b.origin.x);
            let y0 = f32::from(b.origin.y);
            let w = f32::from(b.size.width);
            let h = f32::from(b.size.height);
            if w <= 1.0 || h <= 1.0 {
                continue;
            }
            let px_x = f32::from(pos.x);
            let px_y = f32::from(pos.y);
            if px_x >= x0 && px_x <= x0 + w && px_y >= y0 && px_y <= y0 + h {
                let nx = (px_x - x0) / w;
                let ny = (px_y - y0) / h;
                let zone = PaneDropZone::from_normalized(nx, ny, allow_center);
                return Some(DockDropTarget::Pane {
                    tab_id: active_tab.id,
                    pane_id,
                    zone,
                });
            }
        }
        None
    }

    pub(super) fn on_split_mouse_up(
        &mut self,
        _event: &MouseUpEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        if self.split_drag.take().is_some() {
            changed = true;
            self.schedule_persist_window_state(window, cx);
        }
        if let Some(drag) = self.dock_drag.take() {
            changed = true;
            if !drag.active {
                // Normal click without drag: select the clicked tab if it wasn't active yet.
                if let DockDragSource::Tab { tab_id, .. } = drag.source
                    && let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id)
                {
                    self.select_tab(idx, window, cx);
                }
            } else {
                match (drag.source, drag.target) {
                    (
                        DockDragSource::Pane {
                            tab_id, pane_id, ..
                        },
                        Some(DockDropTarget::Pane {
                            tab_id: dst_tab,
                            pane_id: dst_pane,
                            zone,
                        }),
                    ) if tab_id == dst_tab => {
                        self.move_pane_within_tab(tab_id, pane_id, dst_pane, zone, window, cx);
                    }
                    (
                        DockDragSource::Pane {
                            tab_id, pane_id, ..
                        },
                        Some(DockDropTarget::TabPill { tab_id: dst_tab }),
                    ) => {
                        self.move_pane_to_tab(tab_id, pane_id, dst_tab, window, cx);
                    }
                    (
                        DockDragSource::Pane {
                            tab_id, pane_id, ..
                        },
                        Some(DockDropTarget::NewTab),
                    ) => {
                        self.detach_pane_to_new_tab(tab_id, pane_id, window, cx);
                    }
                    (
                        DockDragSource::Tab {
                            tab_id,
                            is_terminal: true,
                            ..
                        },
                        Some(DockDropTarget::Pane {
                            tab_id: dst_tab,
                            pane_id: dst_pane,
                            zone,
                        }),
                    ) => {
                        self.dock_tab_into_pane(tab_id, dst_tab, dst_pane, zone, window, cx);
                    }
                    (DockDragSource::Tab { tab_id, .. }, None) => {
                        // Finished horizontal tab reorder: activate the moved tab.
                        if let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) {
                            self.select_tab(idx, window, cx);
                        }
                    }
                    _ => {}
                }
            }
        }
        if changed {
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    pub(super) fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() && self.tabs.len() > 1 {
            let next = (self.active_tab + 1) % self.tabs.len();
            self.select_tab(next, window, cx);
        }
    }

    pub(super) fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        if !self.has_any_modal() && self.tabs.len() > 1 {
            let prev = if self.active_tab == 0 {
                self.tabs.len() - 1
            } else {
                self.active_tab - 1
            };
            self.select_tab(prev, window, cx);
        }
    }

    pub(super) fn on_zoom_in(&mut self, _: &ZoomIn, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(self.font_size + 1.0, cx);
    }

    pub(super) fn on_zoom_out(&mut self, _: &ZoomOut, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(self.font_size - 1.0, cx);
    }

    pub(super) fn on_zoom_reset(&mut self, _: &ZoomReset, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(DEFAULT_FONT_SIZE, cx);
    }

}
