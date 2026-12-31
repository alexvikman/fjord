//! Modals, Settings/SFTP tabs, SSH connection builders, SSH config import, and auto-updater.

use super::*;

impl Workspace {
    pub(super) fn close_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.overlay = None;
        self.focus_active_terminal(window, cx);
        cx.notify();
    }

    pub(super) fn find_connections_tab_index(&self) -> Option<usize> {
        self.tabs.iter().position(Tab::is_connections)
    }

    pub(super) fn close_connections_tab(
        &mut self,
        spawn_fallback_if_empty: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(idx) = self.find_connections_tab_index() else {
            return;
        };
        let return_to = self.tabs[idx]
            .connections
            .as_ref()
            .and_then(|c| c.return_to_tab);
        self.tabs.remove(idx);
        if self.tabs.is_empty() {
            if spawn_fallback_if_empty {
                self.add_local_tab(window, cx);
            }
            return;
        }
        if let Some(ret_id) = return_to
            && let Some(ret_idx) = self.tabs.iter().position(|t| t.id == ret_id)
        {
            self.active_tab = ret_idx;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if idx < self.active_tab {
            self.active_tab -= 1;
        }
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    pub(super) fn open_connection_manager(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_connection_manager_for_pane(None, window, cx);
    }

    pub(super) fn open_connection_manager_for_pane(
        &mut self,
        target_pane: Option<(Uuid, Uuid)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_some() {
            return;
        }
        crate::diagnostics::record_breadcrumb("modal:connection_manager");
        self.overlay = None;
        if target_pane.is_none()
            && let Some(idx) = self.find_connections_tab_index()
        {
            self.select_tab(idx, window, cx);
            return;
        }
        let return_to_tab = target_pane
            .map(|(tab_id, _)| tab_id)
            .or_else(|| {
                self.tabs
                    .get(self.active_tab)
                    .filter(|t| !t.is_connections())
                    .map(|t| t.id)
            });
        // If already open with a different target mode, replace cleanly so pane target updates.
        if self.find_connections_tab_index().is_some() {
            self.close_connections_tab(false, window, cx);
        }
        let active_terminal_pane = self
            .tabs
            .get(self.active_tab)
            .filter(|t| !t.is_special() && t.root.is_some())
            .map(|t| (t.id, t.active_pane));
        let modal_target = if target_pane.is_some() {
            ConnectionManagerTarget::ReplacePane
        } else {
            ConnectionManagerTarget::NewTab {
                can_connect_in_pane: active_terminal_pane.is_some(),
            }
        };
        let resolved_pane = target_pane.or(active_terminal_pane);
        let sidebar = self.sidebar.clone();
        let theme = Theme::resolve_surface(
            self.config.settings_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let ui_font = self.ui_font_family.clone();
        let scheme_names: Vec<String> = self.schemes.iter().map(|s| s.name.clone()).collect();
        let modal = cx.new(|cx| {
            ConnectionManagerModal::new(
                sidebar,
                modal_target,
                theme,
                ui_font,
                scheme_names,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            move |this, _, event: &ConnectionManagerEvent, window, cx| match event {
                ConnectionManagerEvent::Connect(profile) => {
                    let profile = profile.clone();
                    this.close_connections_tab(false, window, cx);
                    this.connect_saved_host(&profile, window, cx);
                }
                ConnectionManagerEvent::ConnectInPane(profile) => {
                    let profile = profile.clone();
                    let config = this.ssh_config_for_host(&profile, cx);
                    let color_tag = profile.color.clone();
                    let tags = profile.tags.clone();
                    this.close_connections_tab(false, window, cx);
                    let new_pane_id = if let Some((tab_id, pane_id)) = resolved_pane {
                        this.replace_pane_with_ssh(
                            tab_id,
                            pane_id,
                            config.clone(),
                            color_tag,
                            &tags,
                            window,
                            cx,
                        )
                    } else {
                        this.add_ssh_tab_with_env(
                            config.clone(),
                            None,
                            color_tag,
                            &tags,
                            window,
                            cx,
                        )
                    };
                    if let Some(pid) = new_pane_id {
                        this.apply_host_profile_launch_extras(pid, &profile, &config, window, cx);
                    }
                }
                ConnectionManagerEvent::SplitRight(profile) => {
                    let profile = profile.clone();
                    let config = this.ssh_config_for_host(&profile, cx);
                    let color_tag = profile.color.clone();
                    let tags = profile.tags.clone();
                    this.close_connections_tab(false, window, cx);
                    let new_pane_id = if let Some((tab_id, _)) = resolved_pane
                        && let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                    {
                        this.active_tab = tab_idx;
                        this.split_active_pane_ssh_with_env(
                            SplitAxis::Vertical,
                            config.clone(),
                            color_tag,
                            &tags,
                            window,
                            cx,
                        )
                    } else if this
                        .tabs
                        .get(this.active_tab)
                        .is_some_and(|t| !t.is_special() && t.root.is_some())
                    {
                        this.split_active_pane_ssh_with_env(
                            SplitAxis::Vertical,
                            config.clone(),
                            color_tag,
                            &tags,
                            window,
                            cx,
                        )
                    } else {
                        this.add_ssh_tab_with_env(
                            config.clone(),
                            None,
                            color_tag,
                            &tags,
                            window,
                            cx,
                        )
                    };
                    if let Some(pid) = new_pane_id {
                        this.apply_host_profile_launch_extras(pid, &profile, &config, window, cx);
                    }
                }
                ConnectionManagerEvent::OpenSftp(profile) => {
                    let config = this.ssh_config_for_host(profile, cx);
                    let label = Some(profile.name.clone());
                    this.close_connections_tab(false, window, cx);
                    this.open_sftp_for_config(config, label, window, cx);
                }
                ConnectionManagerEvent::Close => this.close_connections_tab(true, window, cx),
            },
        );
        let obs = cx.observe_in(&modal, window, |this, _, window, cx| {
            this.sync_secure_keyboard_entry(window, cx);
        });
        let tab = Tab {
            id: Uuid::new_v4(),
            root: None,
            settings: None,
            sftp: None,
            connections: Some(ConnectionsTabEntry {
                view: modal,
                _sub: sub,
                _obs: obs,
                return_to_tab,
            }),
            active_pane: Uuid::nil(),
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
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    pub(super) fn open_quick_connect(
        &mut self,
        split_axis: Option<SplitAxis>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = match split_axis {
            Some(axis) => SshLaunchTarget::Split(axis),
            None => SshLaunchTarget::NewTab,
        };
        self.open_quick_connect_with_target(target, window, cx);
    }

    pub(super) fn open_quick_connect_with_target(
        &mut self,
        target: SshLaunchTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_some() {
            return;
        }
        crate::diagnostics::record_breadcrumb("modal:quick_connect");
        self.ssh_launch_target = target;
        let target_badge = match target {
            SshLaunchTarget::NewTab => None,
            SshLaunchTarget::Split(_) => Some("Split Pane"),
            SshLaunchTarget::ReplacePane { .. } => Some("This Pane"),
        };
        let can_save = self.sidebar.read(cx).is_unlocked();
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| {
            QuickConnectModal::new(can_save, target_badge, theme, ui_font, window, cx)
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &QuickConnectEvent, window, cx| match event {
                QuickConnectEvent::Connect { config, save_as } => {
                    let config = config.as_ref().clone();
                    if let Some(name) = save_as {
                        let profile = HostProfile::new(
                            name.clone(),
                            config.host.clone(),
                            config.port,
                            Some(config.username.clone()),
                            None,
                        );
                        let _ = this.sidebar.update(cx, |sb, cx| sb.save_host(profile, cx));
                    }
                    let launch_target = this.ssh_launch_target;
                    this.ssh_launch_target = SshLaunchTarget::NewTab;
                    this.overlay = None;
                    match launch_target {
                        SshLaunchTarget::NewTab => this.add_ssh_tab(config, window, cx),
                        SshLaunchTarget::Split(axis) => {
                            this.split_active_pane_ssh(axis, config, window, cx);
                        }
                        SshLaunchTarget::ReplacePane { tab_id, pane_id } => {
                            this.replace_pane_with_ssh(
                                tab_id,
                                pane_id,
                                config,
                                None,
                                &[],
                                window,
                                cx,
                            );
                        }
                    }
                }
                QuickConnectEvent::OpenConnectionManager => {
                    let pane_target = match this.ssh_launch_target {
                        SshLaunchTarget::ReplacePane { tab_id, pane_id } => Some((tab_id, pane_id)),
                        _ => None,
                    };
                    this.ssh_launch_target = SshLaunchTarget::NewTab;
                    this.open_connection_manager_for_pane(pane_target, window, cx);
                }
                QuickConnectEvent::Cancel => {
                    this.ssh_launch_target = SshLaunchTarget::NewTab;
                    this.close_overlay(window, cx);
                }
            },
        );
        self.overlay = Some(ActiveOverlay::QuickConnect {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        crate::diagnostics::record_breadcrumb("modal:command_palette");
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let has_ssh = self.active_ssh_config(cx).is_some();
        let vault_snap = {
            let sb = self.sidebar.read(cx);
            sb.is_unlocked().then(|| sb.snapshot().clone())
        };

        let palette = cx.new(|cx| {
            CommandPalette::new(theme, ui_font, vault_snap.as_ref(), has_ssh, window, cx)
        });
        let sub = cx.subscribe_in(
            &palette,
            window,
            |this, _, event: &PaletteEvent, window, cx| match event {
                PaletteEvent::Cancel => this.close_overlay(window, cx),
                PaletteEvent::Execute(cmd) => {
                    let cmd = cmd.clone();
                    this.overlay = None;
                    this.execute_palette_command(cmd, window, cx);
                }
            },
        );
        self.overlay = Some(ActiveOverlay::CommandPalette {
            view: palette,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn find_settings_tab_index(&self) -> Option<usize> {
        self.tabs.iter().position(Tab::is_settings)
    }

    pub(super) fn close_settings_tab(
        &mut self,
        revert_preview: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if revert_preview {
            let saved_ui = self.config.ui_theme.clone();
            let saved_scheme = self.config.color_scheme.clone();
            let saved_sftp = self.config.sftp_theme.clone();
            self.apply_theme_preview(&saved_ui, &saved_scheme, saved_sftp.as_deref(), window, cx);
        }
        if let Some(idx) = self.find_settings_tab_index() {
            self.tabs.remove(idx);
            if self.tabs.is_empty() {
                self.add_local_tab(window, cx);
                return;
            }
            if self.active_tab >= self.tabs.len() {
                self.active_tab = self.tabs.len() - 1;
            } else if idx < self.active_tab {
                self.active_tab -= 1;
            }
            self.focus_active_terminal(window, cx);
            self.sync_window_title(window, cx);
            cx.notify();
        }
    }

    pub(super) fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings_at(SettingsSection::Appearance, window, cx);
    }

    pub(super) fn open_settings_at(
        &mut self,
        section: SettingsSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_some() {
            return;
        }
        crate::diagnostics::record_breadcrumb("tab:settings");
        self.overlay = None;
        if let Some(idx) = self.find_settings_tab_index() {
            if let Some(settings) = self.tabs[idx].settings.as_ref() {
                let state = self.update_state.clone();
                settings.view.update(cx, |modal, cx| {
                    modal.set_section(section, cx);
                    modal.set_update_state(state, cx);
                });
            }
            self.select_tab(idx, window, cx);
            return;
        }
        let config = self.config.clone();
        let schemes = self.schemes.clone();
        let mono_fonts = available_mono_fonts(window);
        let all_fonts = all_installed_fonts(window);
        let sidebar = self.sidebar.clone();
        let ui_font = self.ui_font_family.clone();
        let update_state = self.update_state.clone();

        let modal = cx.new(|cx| {
            SettingsModal::new(
                config,
                schemes,
                mono_fonts,
                all_fonts,
                sidebar,
                ui_font,
                section,
                update_state,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &SettingsEvent, window, cx| match event {
                SettingsEvent::PreviewTheme {
                    ui_theme_id,
                    color_scheme_id,
                    sftp_theme_id,
                } => {
                    this.apply_theme_preview(
                        ui_theme_id,
                        color_scheme_id,
                        sftp_theme_id.as_deref(),
                        window,
                        cx,
                    );
                }
                SettingsEvent::Save {
                    config,
                    sync_folder_changed,
                    global_settings_edited,
                    os_profile_edited,
                } => {
                    this.config.apply_local_settings_from(config);
                    if *sync_folder_changed {
                        // Load existing dotfiles from the newly selected sync folder (or seed them
                        // if none exist yet) before applying any explicit edits from this Save.
                        this.config.reload_synced_dotfiles();
                    }
                    if *global_settings_edited {
                        this.config.apply_global_settings_from(config);
                    }
                    if *os_profile_edited {
                        this.config.apply_os_profile_from(config);
                    }
                    this.config.sanitize();
                    crate::perf::set_enabled(this.config.perf_profiler_enabled);
                    let _ = this.config.save_local();
                    if *global_settings_edited {
                        let _ = this.config.save_global_settings();
                    }
                    if *os_profile_edited {
                        let _ = this.config.save_os_settings();
                    }
                    if *sync_folder_changed || *os_profile_edited {
                        bind_keys_with_overrides(cx, &this.config.keybindings);
                    }
                    this.apply_config_to_views(window, cx);

                    let mut needs_vault_unlock = false;
                    if *sync_folder_changed {
                        let cfg = this.config.clone();
                        this.sidebar.update(cx, |sb, cx| {
                            sb.reload_from_config(cfg, cx);
                        });
                        let sb = this.sidebar.read(cx);
                        needs_vault_unlock = !sb.is_unlocked() && sb.vault_exists();
                    } else {
                        let remember = this.config.remember_in_keychain;
                        this.sidebar.update(cx, |sb, cx| {
                            sb.sync_config_flags(remember, cx);
                        });
                    }
                    this.close_settings_tab(false, window, cx);
                    this.schedule_persist_window_state(window, cx);
                    // Broadcast updated local security policies (auto-lock, host-key policy,
                    // paste protection, Secure Keyboard Entry) to all sibling windows.
                    let updated_local = this.config.clone();
                    let origin_window_id = this.window_id;
                    cx.defer(move |cx| {
                        for handle in cx.windows() {
                            if let Some(ws_handle) = handle.downcast::<Workspace>() {
                                let _ = ws_handle.update(cx, |ws, window, cx| {
                                    if ws.window_id != origin_window_id {
                                        ws.config.apply_local_settings_from(&updated_local);
                                        ws.config.sanitize();
                                        ws.apply_config_to_views(window, cx);
                                        ws.sync_secure_keyboard_entry(window, cx);
                                        cx.notify();
                                    }
                                });
                            }
                        }
                    });
                    if needs_vault_unlock {
                        this.open_connection_manager(window, cx);
                    }
                }
                SettingsEvent::VaultDirUpdated(cfg) => {
                    let dir_changed = this.config.vault_dir != cfg.vault_dir;
                    this.config.vault_dir = cfg.vault_dir.clone();
                    this.config.remember_in_keychain = cfg.remember_in_keychain;
                    this.config.require_biometric_unlock = cfg.require_biometric_unlock;
                    let _ = this.config.save_local();
                    if dir_changed && this.config.reload_synced_dotfiles() {
                        bind_keys_with_overrides(cx, &this.config.keybindings);
                        this.apply_config_to_views(window, cx);
                    }
                    cx.notify();
                }
                SettingsEvent::SchemesReloaded(new_schemes) => {
                    this.schemes = new_schemes.clone();
                    cx.notify();
                }
                SettingsEvent::ImportSshConfig => {
                    this.import_ssh_config(window, cx);
                }
                SettingsEvent::OpenSshKeys => {
                    this.open_tools_on_ssh_keys(window, cx);
                }
                SettingsEvent::CheckUpdates(channel) => {
                    this.start_update_check(*channel, false, window, cx);
                }
                SettingsEvent::InstallUpdate(channel) => {
                    this.persist_update_channel(*channel);
                    this.start_update_install(window, cx);
                }
                SettingsEvent::CopyDebugInfo => {
                    this.copy_debug_info_to_clipboard(window, cx);
                }
                SettingsEvent::ExportPerfReport => {
                    this.export_perf_report(window, cx);
                }
                SettingsEvent::RestoreDeviceSession(device_id) => {
                    this.restore_device_session(*device_id, window, cx);
                }
                SettingsEvent::DeleteDeviceBackup(device_id) => {
                    this.sidebar
                        .update(cx, |sb, cx| sb.delete_device_profile(*device_id, cx));
                }
                SettingsEvent::Close => {
                    this.close_settings_tab(true, window, cx);
                }
            },
        );
        let obs = cx.observe_in(&modal, window, |this, _, window, cx| {
            this.sync_secure_keyboard_entry(window, cx);
        });
        let tab_id = Uuid::new_v4();
        let tab = Tab {
            id: tab_id,
            root: None,
            settings: Some(SettingsTabEntry {
                view: modal,
                _sub: sub,
                _obs: obs,
            }),
            sftp: None,
            connections: None,
            active_pane: Uuid::nil(),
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
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    pub(super) fn set_update_state(&mut self, state: UpdateState, cx: &mut Context<Self>) {
        self.update_state = state.clone();
        if let Some(idx) = self.find_settings_tab_index()
            && let Some(settings) = self.tabs[idx].settings.as_ref()
        {
            settings
                .view
                .update(cx, |modal, cx| modal.set_update_state(state, cx));
        }
        cx.notify();
    }

    pub(super) fn start_update_check(
        &mut self,
        channel: UpdateChannel,
        silent_background: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(
            self.update_state,
            UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::ReadyToRestart(_)
        ) {
            return;
        }
        if !silent_background {
            self.set_update_state(UpdateState::Checking, cx);
        }

        let (tx, rx) = async_channel::bounded::<anyhow::Result<Option<crate::updater::ReleaseInfo>>>(1);
        std::thread::Builder::new()
            .name("fjord-update-check".into())
            .spawn(move || {
                if silent_background {
                    std::thread::sleep(Duration::from_secs(3));
                }
                let result = check_for_update(channel);
                let _ = tx.send_blocking(result);
            })
            .ok();

        let weak = cx.entity().downgrade();
        self._update_task = Some(window.spawn(cx, async move |cx| {
            if let Ok(result) = rx.recv().await {
                let _ = cx.update(|_, cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| match result {
                            Ok(Some(release)) => {
                                info!(version = %release.display_version(), "Fjord update available");
                                this.set_update_state(
                                    UpdateState::Available {
                                        release: Box::new(release),
                                        channel,
                                    },
                                    cx,
                                );
                            }
                            Ok(None) => {
                                if !silent_background {
                                    this.set_update_state(
                                        UpdateState::UpToDate {
                                            checked_channel: channel,
                                        },
                                        cx,
                                    );
                                }
                            }
                            Err(err) => {
                                warn!("update check failed: {err:#}");
                                if !silent_background {
                                    this.set_update_state(
                                        UpdateState::Failed(format!("Update check failed: {err}")),
                                        cx,
                                    );
                                }
                            }
                        });
                    }
                });
            }
        }));
    }

    pub(super) fn persist_update_channel(&mut self, channel: UpdateChannel) {
        let target = channel.as_str();
        if self.config.update_channel != target {
            self.config.update_channel = target.to_string();
            if let Err(err) = self.config.save_local() {
                warn!("failed to persist update channel `{target}`: {err:#}");
            }
        }
    }

    pub(super) fn start_update_install(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (release, channel) = match &self.update_state {
            UpdateState::Available { release, channel } => ((**release).clone(), *channel),
            _ => return,
        };
        self.persist_update_channel(channel);
        if !can_self_install_release(&release) {
            open_release_url(&release.html_url, cx);
            return;
        }
        let Some(target) = InstallTarget::detect() else {
            open_release_url(&release.html_url, cx);
            return;
        };

        self.set_update_state(
            UpdateState::Downloading {
                release: Box::new(release.clone()),
                progress: 0.01,
            },
            cx,
        );

        enum Msg {
            Progress(f32),
            Done(anyhow::Result<()>),
        }

        let (tx, rx) = async_channel::bounded::<Msg>(32);
        let rel_for_thread = release.clone();
        let target_for_thread = target.clone();
        if std::thread::Builder::new()
            .name("fjord-update-install".into())
            .spawn(move || {
                let res = download_and_install(&rel_for_thread, &target_for_thread, |p| {
                    let _ = tx.try_send(Msg::Progress(p));
                });
                let _ = tx.send_blocking(Msg::Done(res));
            })
            .is_err()
        {
            self.set_update_state(
                UpdateState::Failed("Failed to start update thread".to_string()),
                cx,
            );
            return;
        }

        let weak = cx.entity().downgrade();
        self._update_task = Some(window.spawn(cx, async move |cx| {
            while let Ok(msg) = rx.recv().await {
                match msg {
                    Msg::Progress(progress) => {
                        let rel = release.clone();
                        let _ = cx.update(|_, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::Downloading {
                                            release: Box::new(rel),
                                            progress,
                                        },
                                        cx,
                                    );
                                });
                            }
                        });
                    }
                    Msg::Done(Ok(())) => {
                        let rel = release.clone();
                        let target_launch = target.clone();
                        let _ = cx.update(|window, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::ReadyToRestart(Box::new(rel)),
                                        cx,
                                    );
                                    mark_app_quitting();
                                    this.persist_closing_window_state(window, cx);
                                    if let Err(err) = target_launch.launch_updated() {
                                        this.set_update_state(
                                            UpdateState::Failed(format!(
                                                "Installed, but restart failed: {err}"
                                            )),
                                            cx,
                                        );
                                    } else {
                                        this.confirmed_close = true;
                                        set_secure_keyboard_entry(false);
                                        cx.quit();
                                    }
                                });
                            }
                        });
                        break;
                    }
                    Msg::Done(Err(err)) => {
                        let _ = cx.update(|_, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::Failed(format!("Update failed: {err}")),
                                        cx,
                                    );
                                });
                            }
                        });
                        break;
                    }
                }
            }
        }));
    }

    pub(super) fn on_check_for_updates(
        &mut self,
        _: &CheckForUpdates,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let channel = UpdateChannel::from_name(&self.config.update_channel);
        self.open_settings_at(SettingsSection::Updates, window, cx);
        self.start_update_check(channel, false, window, cx);
    }

    pub(super) fn open_sftp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        if let Some(ssh_cfg) = self.active_ssh_config(cx) {
            self.open_sftp_for_config(ssh_cfg, None, window, cx);
        } else {
            // Not on an SSH terminal tab: open Connection Manager so the user can launch
            // a standalone SFTP tab for any saved host.
            self.open_connection_manager(window, cx);
        }
    }

    pub(super) fn open_sftp_for_config(
        &mut self,
        ssh_cfg: SshConfig,
        display_label: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb("tab:open_sftp");
        self.overlay = None;
        let target_key = format!("{}@{}:{}", ssh_cfg.username, ssh_cfg.host, ssh_cfg.port);
        if let Some(existing_idx) = self.tabs.iter().position(|t| {
            t.sftp
                .as_ref()
                .is_some_and(|s| s.view.read(cx).ssh_target_key() == target_key)
        }) {
            self.select_tab(existing_idx, window, cx);
            return;
        }

        let theme = Theme::resolve_surface(
            self.config.sftp_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let sftp_prefs = self.config.sftp_view_prefs();
        let ui_font = self.ui_font_family.clone();
        let mono_font = self.mono_font_family.clone();
        let tab_id = Uuid::new_v4();
        let view = cx.new(|cx| {
            SftpBrowserView::new(
                ssh_cfg,
                display_label,
                theme,
                sftp_prefs,
                ui_font,
                mono_font,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &view,
            window,
            move |this, sender, event: &SftpViewEvent, _, cx| match event {
                SftpViewEvent::StateChanged => cx.notify(),
                SftpViewEvent::PrefsChanged(prefs) => {
                    this.config.apply_sftp_view_prefs(prefs);
                    let _ = this.config.save_global_settings();
                    for tab in &this.tabs {
                        if let Some(sftp) = &tab.sftp
                            && sftp.view.entity_id() != sender.entity_id()
                        {
                            sftp.view
                                .update(cx, |v, cx| v.set_prefs(prefs.clone(), cx));
                        }
                    }
                    cx.notify();
                }
            },
        );
        let tab = Tab {
            id: tab_id,
            root: None,
            settings: None,
            sftp: Some(SftpTabEntry { view, _sub: sub }),
            connections: None,
            active_pane: Uuid::nil(),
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
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    pub(super) fn open_tools_on_ssh_keys(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_tools(window, cx);
        if let Some(ActiveOverlay::Tools { view, .. }) = &self.overlay {
            view.update(cx, |m, cx| m.select_ssh_keys_tab(cx));
        }
    }

    pub(super) fn open_tools(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        if !self.sidebar.read(cx).is_unlocked() {
            self.open_connection_manager(window, cx);
            return;
        }
        crate::diagnostics::record_breadcrumb("modal:tools");
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let snapshot = self.sidebar.read(cx).snapshot().without_hosts();
        let active_ssh = self.active_ssh_config(cx);
        let forwards = Arc::clone(&self.forwards);

        let modal = cx.new(|cx| {
            ToolsModal::new(theme, ui_font, snapshot, active_ssh, forwards, window, cx)
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &ToolsModalEvent, window, cx| match event {
                ToolsModalEvent::SaveSnippet(snippet) => {
                    let s = snippet.clone();
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.save_snippet(s, cx);
                    });
                }
                ToolsModalEvent::DeleteSnippet(id) => {
                    let id = *id;
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.delete_snippet(id, cx);
                    });
                }
                ToolsModalEvent::RunSnippet(snippet) => {
                    let cmd = snippet.command.clone();
                    this.overlay = None;
                    this.run_snippet_text(&cmd, window, cx);
                    cx.notify();
                }
                ToolsModalEvent::SaveForward(rule) => {
                    let r = rule.clone();
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.save_forward(r, cx);
                    });
                }
                ToolsModalEvent::DeleteForward(id) => {
                    let id = *id;
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.delete_forward(id, cx);
                    });
                }
                ToolsModalEvent::SaveSshKey(key) => {
                    let k = key.clone();
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.save_ssh_key(k, cx);
                    });
                }
                ToolsModalEvent::DeleteSshKey(id) => {
                    let id = *id;
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.delete_ssh_key(id, cx);
                    });
                }
                ToolsModalEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::Tools {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn import_ssh_config_into_vault(&mut self, cx: &mut Context<Self>) -> Result<usize, String> {
        if !self.sidebar.read(cx).is_unlocked() {
            return Err("Unlock the vault first to import ~/.ssh/config".to_string());
        }
        let entries = load_default_ssh_config()?;
        if entries.is_empty() {
            return Ok(0);
        }

        let imported = self.sidebar.update(cx, |sb, cx| {
            let existing_keys: HashSet<String> = sb
                .snapshot()
                .hosts
                .iter()
                .map(|h| {
                    format!(
                        "{}:{}:{}",
                        h.hostname.to_lowercase(),
                        h.port,
                        h.name.to_lowercase()
                    )
                })
                .collect();

            let group_id = if let Some(existing) = sb
                .snapshot()
                .groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case("SSH Config"))
            {
                existing.id
            } else {
                let group = HostGroup::new("SSH Config", None);
                let id = group.id;
                let _ = sb.save_group(group, cx);
                id
            };

            let mut imported = 0usize;
            for entry in entries {
                let key = format!(
                    "{}:{}:{}",
                    entry.hostname.to_lowercase(),
                    entry.port,
                    entry.alias.to_lowercase()
                );
                if existing_keys.contains(&key) {
                    continue;
                }
                let mut profile = HostProfile::new(
                    entry.alias,
                    entry.hostname,
                    entry.port,
                    entry.username,
                    Some(group_id),
                );
                profile.forward_agent = entry.forward_agent;
                profile.env_vars = entry.env_vars;
                if sb.save_host(profile, cx).is_ok() {
                    imported += 1;
                }
            }
            info!(
                imported,
                "imported hosts from ~/.ssh/config into encrypted vault"
            );
            imported
        });
        Ok(imported)
    }

    pub(super) fn import_ssh_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            self.open_connection_manager(window, cx);
            return;
        }
        match self.import_ssh_config_into_vault(cx) {
            Ok(_) => {
                self.open_connection_manager(window, cx);
            }
            Err(err) => {
                warn!("~/.ssh/config import skipped: {err}");
            }
        }
    }

    pub(super) fn execute_palette_command(
        &mut self,
        cmd: PaletteCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match cmd {
            PaletteCommand::NewLocalTab => self.add_local_tab(window, cx),
            PaletteCommand::ReopenClosedTab => self.reopen_closed_tab(window, cx),
            PaletteCommand::NewWindow => {
                window.dispatch_action(Box::new(NewWindow), cx);
            }
            PaletteCommand::OpenConnectionManager => self.open_connection_manager(window, cx),
            PaletteCommand::QuickConnectSsh => self.open_quick_connect(None, window, cx),
            PaletteCommand::SplitRight => {
                self.split_active_pane_local(SplitAxis::Vertical, window, cx);
            }
            PaletteCommand::SplitDown => {
                self.split_active_pane_local(SplitAxis::Horizontal, window, cx);
            }
            PaletteCommand::SplitRightSsh => {
                self.open_quick_connect(Some(SplitAxis::Vertical), window, cx);
            }
            PaletteCommand::EqualizeSplits => self.equalize_active_splits(window, cx),
            PaletteCommand::TogglePaneZoom => self.toggle_pane_zoom(window, cx),
            PaletteCommand::ToggleBroadcastInput => self.toggle_broadcast_input(cx),
            PaletteCommand::FocusNextPane => self.cycle_pane(true, window, cx),
            PaletteCommand::FocusPrevPane => self.cycle_pane(false, window, cx),
            PaletteCommand::ClosePane => self.close_active_pane(window, cx),
            PaletteCommand::RenameTab => self.start_rename_active_tab(window, cx),
            PaletteCommand::OpenSettings => self.open_settings(window, cx),
            PaletteCommand::ToggleSharePaneWithMcp => {
                if let Some(pane_id) = self
                    .tabs
                    .get(self.active_tab)
                    .filter(|t| !t.is_special() && t.root.is_some())
                    .map(|t| t.active_pane)
                {
                    self.toggle_share_pane_with_mcp(pane_id, window, cx);
                }
            }
            PaletteCommand::OpenMcpActivityLog => self.open_mcp_activity_log(window, cx),
            PaletteCommand::OpenMcpSettings => {
                self.open_settings_at(SettingsSection::Mcp, window, cx);
            }
            PaletteCommand::RevokeAllMcp => {
                global_broker().revoke_all("Revoked via Command Palette");
                cx.notify();
            }
            PaletteCommand::CheckForUpdates => {
                self.on_check_for_updates(&CheckForUpdates, window, cx);
            }
            PaletteCommand::CopyDebugInfo => {
                self.copy_debug_info_to_clipboard(window, cx);
            }
            PaletteCommand::OpenLogsFolder => {
                crate::diagnostics::open_logs_dir_in_file_manager();
                self.focus_active_terminal(window, cx);
            }
            PaletteCommand::ExportPerfReport => {
                self.export_perf_report(window, cx);
            }
            PaletteCommand::OpenSftp => self.open_sftp(window, cx),
            PaletteCommand::ShowSshEventLog => self.open_ssh_event_log(window, cx),
            PaletteCommand::TriggerSshRekey => self.trigger_active_ssh_rekey(window, cx),
            PaletteCommand::RestartSession => self.restart_active_session(window, cx),
            PaletteCommand::SendSshSignal(sig) => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
                        v.send_ssh_signal(sig, cx);
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::OpenSnippetsAndForwards => self.open_tools(window, cx),
            PaletteCommand::ImportSshConfig => self.import_ssh_config(window, cx),
            PaletteCommand::ToggleSidebar => {
                self.on_toggle_sidebar(&ToggleSidebar, window, cx);
            }
            PaletteCommand::ToggleFullScreen => {
                window.toggle_fullscreen();
            }
            PaletteCommand::FindInTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| v.open_search(window, cx));
                }
            }
            PaletteCommand::ClearTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
                        v.clear_terminal_and_scrollback(cx);
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::ResetTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
                        v.reset_terminal_state(cx);
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::ExportScrollback => self.export_active_scrollback(window, cx),
            PaletteCommand::ZoomIn => self.update_font_size(self.font_size + 1.0, cx),
            PaletteCommand::ZoomOut => self.update_font_size(self.font_size - 1.0, cx),
            PaletteCommand::ZoomReset => self.update_font_size(DEFAULT_FONT_SIZE, cx),
            PaletteCommand::ConnectHost(host_id) => {
                let maybe_profile = {
                    let sb = self.sidebar.read(cx);
                    sb.is_unlocked()
                        .then(|| sb.snapshot().hosts.iter().find(|h| h.id == host_id).cloned())
                        .flatten()
                };
                if let Some(profile) = maybe_profile {
                    self.connect_saved_host(&profile, window, cx);
                }
            }
            PaletteCommand::RunSnippet(snippet) => {
                self.run_snippet_text(&snippet.command, window, cx);
            }
        }
    }


    pub(super) fn ssh_config_for_host(&self, profile: &HostProfile, cx: &App) -> SshConfig {
        let snap = self.sidebar.read(cx).snapshot();
        let mut visited = HashSet::new();
        self.build_ssh_config_for_host(profile, &snap.hosts, &snap.ssh_keys, &mut visited, 0)
    }

    pub(super) fn build_ssh_config_for_host(
        &self,
        profile: &HostProfile,
        all_hosts: &[HostProfile],
        all_keys: &[fjord_vault::SshKeyRecord],
        visited: &mut HashSet<Uuid>,
        depth: usize,
    ) -> SshConfig {
        visited.insert(profile.id);
        let username = profile
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| self.config.default_ssh_user.clone())
            .unwrap_or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".to_string())
            });
        let jump_host = if depth < 4 {
            profile
                .jump_host_id
                .filter(|jid| !visited.contains(jid))
                .and_then(|jid| all_hosts.iter().find(|h| h.id == jid))
                .map(|jump_profile| {
                    Box::new(self.build_ssh_config_for_host(
                        jump_profile,
                        all_hosts,
                        all_keys,
                        visited,
                        depth + 1,
                    ))
                })
        } else {
            None
        };
        let private_key_pem = profile
            .vault_key_id
            .and_then(|kid| all_keys.iter().find(|k| k.id == kid))
            .map(|rec| fjord_ssh::ssh::RedactedKeyPem::new(rec.private_key_pem.clone()));
        let auth = match profile.password.as_deref().filter(|p| !p.is_empty()) {
            Some(pwd) => SshAuth::AgentOrPassword(zeroize::Zeroizing::new(pwd.to_string())),
            None => SshAuth::Agent,
        };
        let proxy = profile
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .or_else(|| {
                self.config
                    .default_ssh_proxy
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
            })
            .and_then(|raw| match fjord_ssh::SshProxyConfig::parse(raw) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    warn!("ignoring invalid saved proxy URL for host: {err}");
                    None
                }
            });
        SshConfig {
            host: profile.hostname.clone(),
            port: profile.port,
            username,
            auth,
            host_key_policy: if self.config.host_key_policy == "strict" {
                HostKeyPolicy::Strict
            } else {
                HostKeyPolicy::TrustOnFirstUse
            },
            term: "xterm-256color".to_string(),
            size: Default::default(),
            keepalive_interval_secs: self.config.ssh_keepalive_secs,
            forward_agent: profile.forward_agent,
            preferred_key_fingerprint: profile.ssh_key_fingerprint.clone(),
            private_key_pem,
            jump_host,
            proxy,
            env_vars: profile.env_vars.clone(),
            startup_command: profile.startup_command.clone(),
            tunnel_only: profile.tunnel_only,
            known_hosts_path: None,
            agent_socket_override: None,
        }
    }

    pub(super) fn connect_saved_host(
        &mut self,
        profile: &HostProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let config = self.ssh_config_for_host(profile, cx);
        let color_tag = profile.color.clone();
        if let Some(pane_id) = self.add_ssh_tab_with_env(
            config.clone(),
            None,
            color_tag,
            &profile.tags,
            window,
            cx,
        ) {
            self.apply_host_profile_launch_extras(pane_id, profile, &config, window, cx);
        }
    }

    /// Find a live terminal pane entity anywhere in this window by its `pane_id`.
    pub(super) fn find_pane_view(&self, pane_id: Uuid) -> Option<Entity<TerminalView>> {
        self.tabs
            .iter()
            .find_map(|t| t.root.as_ref().and_then(|r| r.find(pane_id)).map(|e| e.view.clone()))
    }

    /// Apply per-host terminal color scheme override, automatic local session logging, and
    /// auto-started saved port forwards (`-L`/`-R`/`-D`) bound to `pane_id`'s lifetime.
    pub(super) fn apply_host_profile_launch_extras(
        &mut self,
        pane_id: Uuid,
        profile: &HostProfile,
        ssh_config: &SshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(view) = self.find_pane_view(pane_id) {
            if let Some(scheme_name) = profile
                .color_scheme
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let host_theme =
                    Theme::compose(&self.config.ui_theme, scheme_name, &self.schemes);
                let scheme_owned = scheme_name.to_string();
                view.update(cx, |v, cx| {
                    v.set_scheme_override(Some(scheme_owned), host_theme, cx);
                });
            }

            if profile.auto_log_session && !view.read(cx).is_logging() {
                super::tabs::start_auto_ssh_session_log(
                    &view,
                    &profile.hostname,
                    self.config.session_log_timestamps,
                    cx,
                );
            }
        }

        if !profile.port_forwards.is_empty() {
            let forwards_mgr = Arc::clone(&self.forwards);
            let rules = profile.port_forwards.clone();
            let base_cfg = ssh_config.clone();
            let mut ids = Vec::with_capacity(rules.len());
            for idx in 0..rules.len() {
                ids.push(format!("host-{pane_id}-{idx}"));
            }
            self.pane_forwards.insert(pane_id, ids.clone());
            let weak_view = self.find_pane_view(pane_id).map(|v| v.downgrade());

            window
                .spawn(cx, async move |cx| {
                    let results: Vec<(String, Result<(), String>)> = cx
                        .background_executor()
                        .spawn(async move {
                            let mut out = Vec::with_capacity(rules.len());
                            for (rule, id) in rules.into_iter().zip(ids) {
                                let label = fjord_vault::format_host_port_forwards(
                                    std::slice::from_ref(&rule),
                                );
                                let res = match rule.direction {
                                    fjord_vault::ForwardDirection::Local => {
                                        forwards_mgr.start_local(
                                            fjord_ssh::forward::LocalForwardSpec {
                                                id,
                                                ssh: base_cfg.clone(),
                                                bind_host: rule.bind_host,
                                                bind_port: rule.bind_port,
                                                target_host: rule.target_host,
                                                target_port: rule.target_port,
                                            },
                                        )
                                    }
                                    fjord_vault::ForwardDirection::Remote => {
                                        forwards_mgr.start_remote(
                                            fjord_ssh::forward::RemoteForwardSpec {
                                                id,
                                                ssh: base_cfg.clone(),
                                                remote_bind_host: rule.bind_host,
                                                remote_bind_port: rule.bind_port,
                                                local_target_host: rule.target_host,
                                                local_target_port: rule.target_port,
                                            },
                                        )
                                        .map(|_| ())
                                    }
                                    fjord_vault::ForwardDirection::Dynamic => {
                                        forwards_mgr.start_dynamic(
                                            fjord_ssh::forward::DynamicForwardSpec {
                                                id,
                                                ssh: base_cfg.clone(),
                                                bind_host: rule.bind_host,
                                                bind_port: rule.bind_port,
                                            },
                                        )
                                    }
                                };
                                out.push((label, res));
                            }
                            out
                        })
                        .await;

                    let ok_count = results.iter().filter(|(_, r)| r.is_ok()).count();
                    let first_err = results.iter().find_map(|(lbl, r)| {
                        r.as_ref().err().map(|e| format!("{lbl}: {e}"))
                    });
                    if let Some(weak) = weak_view
                        && let Some(view) = weak.upgrade()
                    {
                        let _ = cx.update(|_, cx| {
                            view.update(cx, |v, cx| {
                                if let Some(err) = first_err {
                                    v.show_toast(format!("Port forward failed ({err})"), cx);
                                } else if ok_count > 0 {
                                    v.show_toast(
                                        format!(
                                            "Started {ok_count} saved port forward{}",
                                            if ok_count == 1 { "" } else { "s" }
                                        ),
                                        cx,
                                    );
                                }
                            });
                        });
                    }
                })
                .detach();
        }
    }

    pub(super) fn stop_pane_forwards(&mut self, pane_id: Uuid) {
        if let Some(ids) = self.pane_forwards.remove(&pane_id) {
            for id in ids {
                self.forwards.stop(&id);
            }
        }
    }

    pub(super) fn open_ssh_event_log(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        let Some(view) = self.active_pane_view() else {
            return;
        };
        crate::diagnostics::record_breadcrumb("modal:ssh_event_log");
        let (target_label, lines) = {
            let v = view.read(cx);
            if v.kind() != SessionKind::Ssh {
                return;
            }
            let target = v
                .ssh_config()
                .map(SshConfig::display_target)
                .unwrap_or_else(|| v.default_tab_title().to_string());
            (target, v.ssh_event_log())
        };
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let mono_font = self.mono_font_family.clone();
        let modal = cx.new(|cx| {
            SshEventLogModal::new(theme, ui_font, mono_font, target_label, lines, window, cx)
        });
        let weak_pane = view.downgrade();
        let modal_for_sub = modal.clone();
        let sub = cx.subscribe_in(
            &modal,
            window,
            move |this, _, event: &SshEventLogEvent, window, cx| match event {
                SshEventLogEvent::Refresh => {
                    if let Some(pane) = weak_pane.upgrade() {
                        let fresh = pane.read(cx).ssh_event_log();
                        modal_for_sub.update(cx, |m, cx| m.set_lines(fresh, cx));
                    }
                }
                SshEventLogEvent::TriggerRekey => {
                    if let Some(pane) = weak_pane.upgrade() {
                        pane.update(cx, |v, cx| v.trigger_ssh_rekey(cx));
                        let fresh = pane.read(cx).ssh_event_log();
                        modal_for_sub.update(cx, |m, cx| m.set_lines(fresh, cx));
                    }
                }
                SshEventLogEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::SshEventLog {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    pub(super) fn trigger_active_ssh_rekey(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(view) = self.active_pane_view() {
            view.update(cx, |v, cx| {
                v.trigger_ssh_rekey(cx);
                v.focus(window, cx);
            });
        }
    }

    pub(super) fn restart_active_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if tab.is_special() {
            return;
        }
        let tab_id = tab.id;
        let pane_id = tab.active_pane;
        let Some(view) = tab.active_view().cloned() else {
            return;
        };
        let kind = view.read(cx).kind();
        match kind {
            SessionKind::Ssh => {
                view.update(cx, |v, cx| {
                    v.restart_ssh_now(cx);
                    v.focus(window, cx);
                });
            }
            SessionKind::Local => {
                let cwd = view.read(cx).current_working_dir();
                self.replace_pane_with_local(tab_id, pane_id, cwd, window, cx);
            }
        }
    }

    pub(super) fn build_imported_ssh_config(
        &self,
        entry: &ImportedSshHost,
        all_entries: &[ImportedSshHost],
        depth: usize,
    ) -> Result<SshConfig, String> {
        let default_user = self
            .config
            .default_ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let username = entry
            .username
            .clone()
            .or_else(|| default_user.map(ToString::to_string))
            .or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .ok()
            })
            .unwrap_or_else(|| "root".to_string());

        let jump_host = if depth < 4 {
            entry.proxy_jump.as_deref().and_then(|pj| {
                let first_hop = pj.split(',').next()?.trim();
                if let Some(hop_entry) = all_entries
                    .iter()
                    .find(|e| e.alias.eq_ignore_ascii_case(first_hop))
                {
                    self.build_imported_ssh_config(hop_entry, all_entries, depth + 1)
                        .ok()
                        .map(Box::new)
                } else {
                    let mut parsed = SshConfig::parse_target(first_hop).ok()?;
                    parsed.keepalive_interval_secs = self.config.ssh_keepalive_secs;
                    if self.config.host_key_policy == "strict" {
                        parsed.host_key_policy = HostKeyPolicy::Strict;
                    }
                    Some(Box::new(parsed))
                }
            })
        } else {
            None
        };

        let cfg = SshConfig {
            host: entry.hostname.clone(),
            port: entry.port,
            username,
            auth: SshAuth::Agent,
            host_key_policy: if self.config.host_key_policy == "strict" {
                HostKeyPolicy::Strict
            } else {
                HostKeyPolicy::TrustOnFirstUse
            },
            term: "xterm-256color".to_string(),
            size: Default::default(),
            keepalive_interval_secs: self.config.ssh_keepalive_secs,
            forward_agent: entry.forward_agent,
            preferred_key_fingerprint: None,
            private_key_pem: None,
            jump_host,
            proxy: None,
            env_vars: entry.env_vars.clone(),
            startup_command: None,
            tunnel_only: false,
            known_hosts_path: None,
            agent_socket_override: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub(super) fn resolve_ipc_ssh_config(&self, target: &str, cx: &Context<Self>) -> Result<SshConfig, String> {
        let query = target.trim();
        let snap = self.sidebar.read(cx).snapshot();

        // 1. Match a saved Vault host by name, UUID, `user@hostname`, or hostname.
        if let Some(profile) = snap.hosts.iter().find(|h| {
            h.name.eq_ignore_ascii_case(query)
                || h.id.to_string().eq_ignore_ascii_case(query)
                || h.username
                    .as_deref()
                    .is_some_and(|u| format!("{u}@{}", h.hostname).eq_ignore_ascii_case(query))
                || h.hostname.eq_ignore_ascii_case(query)
        }) {
            return Ok(self.ssh_config_for_host(profile, cx));
        }

        let default_user = self
            .config
            .default_ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // 2. Fall back to `~/.ssh/config` aliases (including `ProxyJump` chains).
        if let Ok(entries) = load_default_ssh_config()
            && let Some(entry) = entries.iter().find(|e| e.alias.eq_ignore_ascii_case(query))
        {
            return self.build_imported_ssh_config(entry, &entries, 0);
        }

        // 3. Direct `user@host[:port]` or hostname target (authenticates via SSH Agent).
        let mut cfg = SshConfig::parse_target(query)?;
        cfg.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        if !query.contains('@')
            && let Some(user) = default_user
        {
            cfg.username = user.to_string();
            cfg.validate()?;
        }
        if self.config.host_key_policy == "strict" {
            cfg.host_key_policy = HostKeyPolicy::Strict;
        }
        Ok(cfg)
    }

    pub(super) fn build_debug_info_markdown(&self, window: &Window, cx: &App) -> String {
        let mut total_panes = 0usize;
        let mut ssh_panes = 0usize;
        let mut sftp_tabs = 0usize;
        for tab in &self.tabs {
            if tab.is_sftp() {
                sftp_tabs += 1;
            }
            tab.for_each_view(&mut |view| {
                total_panes += 1;
                if view.read(cx).kind() == SessionKind::Ssh {
                    ssh_panes += 1;
                }
            });
        }
        let vp = window.viewport_size();
        let snap = crate::diagnostics::DebugInfoSnapshot {
            version: crate::updater::current_version_label(),
            build_profile: if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            os_summary: crate::diagnostics::os_version_summary().to_string(),
            arch: std::env::consts::ARCH,
            cpu_count: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            viewport_width_px: f32::from(vp.width).round().max(0.0) as u32,
            viewport_height_px: f32::from(vp.height).round().max(0.0) as u32,
            scale_factor: window.scale_factor(),
            ui_theme: self.config.ui_theme.clone(),
            color_scheme: self.config.color_scheme.clone(),
            font_family: self.mono_font_family.to_string(),
            font_size: self.font_size,
            line_height: self.config.line_height,
            total_tabs: self.tabs.len(),
            total_panes,
            ssh_panes,
            sftp_tabs,
            vault_unlocked: self.sidebar.read(cx).is_unlocked(),
            perf_enabled: crate::perf::is_enabled(),
            perf_log_bytes: crate::perf::log_file_size_bytes().unwrap_or(0),
            app_log_bytes: crate::diagnostics::app_log_size_bytes().unwrap_or(0),
            crash_reports: crate::diagnostics::crash_report_count(),
            logs_dir_display: crate::diagnostics::shorten_path_for_debug(
                &crate::diagnostics::logs_dir(),
            ),
        };
        crate::diagnostics::format_debug_info_markdown(&snap)
    }

    pub(super) fn copy_debug_info_to_clipboard(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let md = self.build_debug_info_markdown(window, cx);
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(md));
        if let Some(view) = self.active_pane_view() {
            view.update(cx, |v, cx| {
                v.show_toast("Debug info copied to clipboard", cx);
            });
        }
        self.focus_active_terminal(window, cx);
    }

    pub(super) fn export_perf_report(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        crate::perf::flush();
        let debug_header = self.build_debug_info_markdown(window, cx);
        let default_dir = dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let unix_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (ts, _) = crate::diagnostics::utc_timestamp_strings(unix_secs);
        let default_name = format!("fjord-perf-{ts}.md");
        let receiver = cx.prompt_for_new_path(&default_dir, Some(&default_name));
        let weak_view = self.active_pane_view().map(|v| v.downgrade());

        let task = window.spawn(cx, async move |cx| {
            let Ok(Ok(Some(dest_path))) = receiver.await else {
                return;
            };
            // Brief settle wait so the background perf thread finishes flushing the pending summary.
            cx.background_executor()
                .timer(Duration::from_millis(75))
                .await;
            let dest_for_write = dest_path.clone();
            let write_res = cx
                .background_executor()
                .spawn(async move {
                    let report = crate::perf::export_report_markdown(&debug_header);
                    crate::diagnostics::write_private_report_file(&dest_for_write, &report)
                })
                .await;
            let _ = cx.update(|_window, cx| match write_res {
                Ok(()) => {
                    let display_path = crate::diagnostics::shorten_path_for_debug(&dest_path);
                    info!(path = %display_path, "Exported performance report");
                    if let Some(target) = weak_view.as_ref().and_then(gpui::WeakEntity::upgrade) {
                        target.update(cx, |v, cx| {
                            v.show_toast("Performance report exported", cx);
                        });
                    }
                }
                Err(err) => {
                    let display_path = crate::diagnostics::shorten_path_for_debug(&dest_path);
                    warn!(path = %display_path, "Failed to export performance report: {err}");
                    if let Some(target) = weak_view.as_ref().and_then(gpui::WeakEntity::upgrade) {
                        target.update(cx, |v, cx| {
                            v.show_toast(format!("Export failed: {err}"), cx);
                        });
                    }
                }
            });
        });
        self._export_task = Some(task);
    }

}
