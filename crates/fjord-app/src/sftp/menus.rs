//! Native macOS NSMenu and GPUI fallback menus (file context menu, path jump menu, column picker) and OS open/preview helpers.

use super::*;

impl SftpBrowserView {
    pub(super) fn open_remote_file_in_os(
        &mut self,
        entry_name: String,
        app: Option<PathBuf>,
        quick_look: bool,
        windows_open_with: bool,
        auto_upload_on_save: bool,
        cx: &mut Context<Self>,
    ) {
        let remote_path = join_remote_path(&self.remote_path, &entry_name);
        let remote_path_for_watch = remote_path.clone();
        let entry_meta = self
            .remote_entries
            .iter()
            .find(|e| e.name == entry_name)
            .map(|e| (e.size, e.mtime));
        let (known_size, known_mtime) = match entry_meta {
            Some((sz, mt)) => (Some(sz), mt),
            None => (None, None),
        };
        let session = self.browse_session.clone_for_worker();
        let target_scope = self.ssh_target_key();
        let display = sanitize_terminal_text(&entry_name);
        // Never directly execute unquarantined remote executables/scripts/launchers with the OS default handler.
        if !quick_look
            && !auto_upload_on_save
            && app.is_none()
            && !windows_open_with
            && native_menu::is_dangerous_remote_open_filename(&entry_name)
        {
            self.push_log(
                LogLevel::Error,
                format!(
                    "Blocked direct OS execution of remote executable/script \"{display}\" — download it locally or use Edit / Open With instead."
                ),
            );
            cx.notify();
            return;
        }
        let verb = if quick_look {
            "Quick Look"
        } else if auto_upload_on_save {
            "Editing (auto-upload)"
        } else {
            "Opening"
        };
        self.push_log(LogLevel::Info, format!("{verb} remote file \"{display}\"…"));
        cx.notify();

        let task_id = self.alloc_bg_task_id();
        let task = cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let temp_dir =
                        native_menu::remote_preview_temp_dir_for(&target_scope, &remote_path)?;
                    let cancel = Arc::new(AtomicBool::new(false));
                    let outcome = session.download_file_streaming(
                        remote_path,
                        temp_dir,
                        TransferConflictPolicy::Overwrite,
                        known_size,
                        known_mtime,
                        cancel,
                        |_| {},
                    )?;
                    Ok::<PathBuf, String>(PathBuf::from(outcome.dest_path))
                })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.bg_tasks.remove(&task_id);
                        match res {
                            Ok(local_tmp) => {
                                if !quick_look {
                                    this.register_watched_edit(
                                        local_tmp.clone(),
                                        remote_path_for_watch.clone(),
                                        display.clone(),
                                        auto_upload_on_save,
                                        cx,
                                    );
                                }
                                if quick_look {
                                    #[cfg(target_os = "macos")]
                                    native_menu::quick_look_path(&local_tmp);
                                } else if windows_open_with {
                                    #[cfg(windows)]
                                    native_menu::open_with_dialog_windows(&local_tmp);
                                    #[cfg(not(windows))]
                                    native_menu::open_path_with_os(&local_tmp, app.as_deref());
                                } else {
                                    native_menu::open_path_with_os(&local_tmp, app.as_deref());
                                }
                            }
                            Err(err) => {
                                this.push_log(
                                    LogLevel::Error,
                                    format!("Could not open \"{display}\": {err}"),
                                );
                            }
                        }
                        cx.notify();
                    });
                }
            });
        });
        self.bg_tasks.insert(task_id, task);
    }

    pub(super) fn open_column_menu(
        &mut self,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.context_menu = None;
        self.path_menu = None;
        if !native_menu::is_supported() {
            self.column_menu = Some(pos);
            cx.notify();
            return;
        }
        let is_iso = self.prefs.date_format == "iso";
        let items = vec![
            NativeMenuItem::action_checked(1, "Size", self.prefs.show_size, None),
            NativeMenuItem::action_checked(2, "Date", self.prefs.show_date, None),
            NativeMenuItem::action_checked(3, "Kind", self.prefs.show_kind, None),
            NativeMenuItem::action_checked(4, "Permissions", self.prefs.show_permissions, None),
            NativeMenuItem::Separator,
            NativeMenuItem::action_checked(
                5,
                "Keep Folders on Top",
                self.prefs.folders_first,
                None,
            ),
            NativeMenuItem::submenu(
                "Date Format",
                vec![
                    NativeMenuItem::action_checked(6, "21 Dec 2026 at 14:01", !is_iso, None),
                    NativeMenuItem::action_checked(7, "2026-12-21 14:01", is_iso, None),
                ],
            ),
        ];
        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self.column_menu = None;
            self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update(cx, |this, cx| match choice {
                    1 => this.update_prefs_and_persist(|p| p.show_size = !p.show_size, cx),
                    2 => this.update_prefs_and_persist(|p| p.show_date = !p.show_date, cx),
                    3 => this.update_prefs_and_persist(|p| p.show_kind = !p.show_kind, cx),
                    4 => this.update_prefs_and_persist(
                        |p| p.show_permissions = !p.show_permissions,
                        cx,
                    ),
                    5 => this.update_prefs_and_persist(|p| p.folders_first = !p.folders_first, cx),
                    6 => this
                        .update_prefs_and_persist(|p| p.date_format = "readable".to_string(), cx),
                    7 => this.update_prefs_and_persist(|p| p.date_format = "iso".to_string(), cx),
                    _ => {}
                });
            }));
            cx.notify();
        }
    }

    pub(super) fn render_column_menu(&self, pos: Point<Pixels>, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_iso = self.prefs.date_format == "iso";
        let row = |id: &'static str, label: &'static str, checked: bool| {
            div()
                .id(id)
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(4.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .text_size(px(12.0))
                .text_color(theme.text_primary)
                .cursor_default()
                .hover(|h| h.bg(theme.button_hover_bg))
                .child(
                    div()
                        .w(px(12.0))
                        .text_size(px(11.0))
                        .text_color(theme.accent)
                        .child(if checked { "✓" } else { "" }),
                )
                .child(label)
        };
        let sep = || {
            div()
                .h(px(1.0))
                .mx(px(6.0))
                .my(px(3.0))
                .bg(theme.chrome_border)
        };

        div()
            .id("sftp-col-menu-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.column_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.column_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(
                anchored().position(pos).snap_to_window().child(
                    div()
                        .id("sftp-col-menu-card")
                        .min_w(px(195.0))
                        .p(px(5.0))
                        .rounded(px(8.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(theme.modal_border())
                        .shadow_lg()
                        .flex()
                        .flex_col()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(row("sftp-cm-size", "Size", self.prefs.show_size).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_size = !p.show_size, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(row("sftp-cm-date", "Date", self.prefs.show_date).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_date = !p.show_date, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(row("sftp-cm-kind", "Kind", self.prefs.show_kind).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_kind = !p.show_kind, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            row("sftp-cm-perms", "Permissions", self.prefs.show_permissions)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.column_menu = None;
                                        this.update_prefs_and_persist(
                                            |p| p.show_permissions = !p.show_permissions,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(
                            row(
                                "sftp-cm-folders",
                                "Keep Folders on Top",
                                self.prefs.folders_first,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.folders_first = !p.folders_first,
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            row("sftp-cm-fmt-read", "21 Dec 2026 at 14:01", !is_iso).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.date_format = "readable".to_string(),
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            row("sftp-cm-fmt-iso", "2026-12-21 14:01", is_iso).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.date_format = "iso".to_string(),
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        ),
                ),
            )
            .into_any_element()
    }

    pub(super) fn open_path_menu(
        &mut self,
        side: PaneSide,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            if self.path_menu.as_ref().is_some_and(|m| m.side == side) {
                self.path_menu = None;
            } else {
                self.path_menu = Some(PathMenuState { side, pos });
            }
            cx.notify();
            return;
        }

        enum PathAction {
            NavRemote(String),
            NavLocal(PathBuf),
            EditPath,
        }

        let mut items: Vec<NativeMenuItem> = Vec::new();
        let mut actions: Vec<PathAction> = Vec::new();
        fn push_path_act(
            items: &mut Vec<NativeMenuItem>,
            actions: &mut Vec<PathAction>,
            title: String,
            checked: bool,
            icon: Option<PathBuf>,
            act: PathAction,
        ) {
            let id = actions.len();
            actions.push(act);
            items.push(NativeMenuItem::action_checked(id, title, checked, icon));
        }

        if side == PaneSide::Remote {
            let (_, ancestors) =
                build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                push_path_act(
                    &mut items,
                    &mut actions,
                    sanitize_terminal_text(label),
                    idx == 0,
                    None,
                    PathAction::NavRemote(target_path.clone()),
                );
            }
            if let Some(home) = &self.remote_home
                && !ancestors.iter().any(|(_, p)| p == home)
            {
                items.push(NativeMenuItem::Separator);
                let home_label = home
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or("~");
                push_path_act(
                    &mut items,
                    &mut actions,
                    format!("Home ({})", sanitize_terminal_text(home_label)),
                    false,
                    None,
                    PathAction::NavRemote(home.clone()),
                );
            }
        } else {
            let local_home = dirs::home_dir();
            let (_, ancestors) = build_local_breadcrumbs(&self.local_path, local_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                push_path_act(
                    &mut items,
                    &mut actions,
                    sanitize_terminal_text(label),
                    idx == 0,
                    Some(target_path.clone()),
                    PathAction::NavLocal(target_path.clone()),
                );
            }
            let mut shortcuts: Vec<(&'static str, PathBuf)> = Vec::new();
            if let Some(home) = local_home
                && !ancestors.iter().any(|(_, p)| p == &home)
            {
                shortcuts.push(("Home", home));
            }
            if let Some(desktop) = dirs::desktop_dir()
                && desktop.is_dir()
                && desktop != self.local_path
            {
                shortcuts.push(("Desktop", desktop));
            }
            if let Some(dl) = dirs::download_dir()
                && dl.is_dir()
                && dl != self.local_path
            {
                shortcuts.push(("Downloads", dl));
            }
            if !shortcuts.is_empty() {
                items.push(NativeMenuItem::Separator);
                for (label, path) in shortcuts {
                    push_path_act(
                        &mut items,
                        &mut actions,
                        label.to_string(),
                        false,
                        Some(path.clone()),
                        PathAction::NavLocal(path),
                    );
                }
            }
        }

        items.push(NativeMenuItem::Separator);
        push_path_act(
            &mut items,
            &mut actions,
            "Edit Path…".to_string(),
            false,
            None,
            PathAction::EditPath,
        );

        let is_dark = self.theme.is_ui_dark();
        if let Some(menu_future) = native_menu::popup_context_menu(window, pos, is_dark, items, cx) {
            let task = cx.spawn_in(window, async move |weak, cx| {
                if let Some(chosen_id) = menu_future.await
                    && let Some(action) = actions.into_iter().nth(chosen_id)
                {
                    let _ = cx.update(|window, cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.focused_pane = side;
                                match action {
                                    PathAction::NavRemote(p) => {
                                        if p != this.remote_path {
                                            this.navigate_remote(p, cx);
                                        }
                                    }
                                    PathAction::NavLocal(p) => {
                                        if p != this.local_path {
                                            this.navigate_local(p, cx);
                                        }
                                    }
                                    PathAction::EditPath => {
                                        if side == PaneSide::Remote {
                                            this.remote_path_buf
                                                .set_text(this.remote_path.clone());
                                            this.remote_path_buf.select_all();
                                            this.remote_path_editing = true;
                                            this.active_field = ActiveTextField::RemotePath;
                                        } else {
                                            this.local_path_buf
                                                .set_text(this.local_path.display().to_string());
                                            this.local_path_buf.select_all();
                                            this.local_path_editing = true;
                                            this.active_field = ActiveTextField::LocalPath;
                                        }
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                }
                            });
                        }
                    });
                }
            });
            self._menu_task = Some(task);
        }
    }

    pub(super) fn open_context_menu(
        &mut self,
        side: PaneSide,
        entry_name: Option<String>,
        entry_is_dir: bool,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb(match side {
            PaneSide::Remote => "sftp:remote_context_menu",
            PaneSide::Local => "sftp:local_context_menu",
        });
        self.path_menu = None;
        if !native_menu::is_supported() {
            self.context_menu = Some(ContextMenuState {
                side,
                entry_name,
                entry_is_dir,
                pos,
            });
            cx.notify();
            return;
        }

        enum SftpMenuAction {
            Transfer,
            Open,
            EditAutoUpload,
            #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
            OpenWith(PathBuf),
            #[cfg_attr(not(windows), allow(dead_code))]
            OpenWithDialog,
            #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
            QuickLook,
            CopyFiles,
            PasteFiles,
            Rename,
            Chmod,
            Reveal,
            CopyPath,
            NewFolder,
            NewFile,
            Refresh,
            MoveToTrash,
            Delete,
        }

        let mut items: Vec<NativeMenuItem> = Vec::new();
        let mut actions: Vec<SftpMenuAction> = Vec::new();
        fn push_sftp_act(
            items: &mut Vec<NativeMenuItem>,
            actions: &mut Vec<SftpMenuAction>,
            title: String,
            act: SftpMenuAction,
        ) {
            let id = actions.len();
            actions.push(act);
            items.push(NativeMenuItem::action(id, title));
        }

        let is_remote = side == PaneSide::Remote;
        let sel_count = if is_remote {
            self.remote_selected.len()
        } else {
            self.local_selected.len()
        };

        if let Some(ref name) = entry_name {
            let quoted = truncate_menu_name(name, 38);
            let transfer_label = if is_remote {
                if sel_count > 1 {
                    format!("Download {sel_count} Items")
                } else {
                    format!("Download \"{quoted}\"")
                }
            } else if sel_count > 1 {
                format!("Upload {sel_count} Items")
            } else {
                format!("Upload \"{quoted}\"")
            };
            push_sftp_act(&mut items, &mut actions, transfer_label, SftpMenuAction::Transfer);

            items.push(NativeMenuItem::Separator);
            push_sftp_act(
                &mut items,
                &mut actions,
                if entry_is_dir {
                    "Open Folder".to_string()
                } else {
                    "Open".to_string()
                },
                SftpMenuAction::Open,
            );
            if !entry_is_dir {
                if is_remote {
                    push_sftp_act(
                        &mut items,
                        &mut actions,
                        "Edit & Auto-Upload".to_string(),
                        SftpMenuAction::EditAutoUpload,
                    );
                }
                let local_probe = (!is_remote).then(|| self.local_path.join(name));
                let apps = native_menu::open_with_apps_for_file(local_probe.as_deref(), name);
                if !apps.is_empty() {
                    let mut sub_items = Vec::with_capacity(apps.len());
                    for (app_label, app_path) in apps {
                        let id = actions.len();
                        actions.push(SftpMenuAction::OpenWith(app_path.clone()));
                        sub_items.push(NativeMenuItem::Action {
                            id,
                            title: app_label,
                            enabled: true,
                            checked: false,
                            icon_path: Some(app_path),
                        });
                    }
                    items.push(NativeMenuItem::submenu("Open With", sub_items));
                }
                #[cfg(windows)]
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Open With…".to_string(),
                    SftpMenuAction::OpenWithDialog,
                );
                #[cfg(target_os = "macos")]
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    format!("Quick Look \"{quoted}\""),
                    SftpMenuAction::QuickLook,
                );
            }

            items.push(NativeMenuItem::Separator);
            if !is_remote {
                let copy_label = if sel_count > 1 {
                    format!("Copy {sel_count} Items")
                } else {
                    format!("Copy \"{quoted}\"")
                };
                push_sftp_act(&mut items, &mut actions, copy_label, SftpMenuAction::CopyFiles);
            } else if !native_menu::read_clipboard_files().is_empty() {
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Paste Files (Upload)".to_string(),
                    SftpMenuAction::PasteFiles,
                );
            }
            push_sftp_act(&mut items, &mut actions, "Rename…".to_string(), SftpMenuAction::Rename);
            if is_remote {
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Permissions (chmod)…".to_string(),
                    SftpMenuAction::Chmod,
                );
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Copy Remote Path".to_string(),
                    SftpMenuAction::CopyPath,
                );
            } else {
                let reveal_label = if cfg!(target_os = "macos") {
                    "Reveal in Finder"
                } else if cfg!(windows) {
                    "Reveal in File Explorer"
                } else {
                    "Show in File Manager"
                };
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    reveal_label.to_string(),
                    SftpMenuAction::Reveal,
                );
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Copy Local Path".to_string(),
                    SftpMenuAction::CopyPath,
                );
            }

            items.push(NativeMenuItem::Separator);
            push_sftp_act(
                &mut items,
                &mut actions,
                "New Folder…".to_string(),
                SftpMenuAction::NewFolder,
            );
            push_sftp_act(
                &mut items,
                &mut actions,
                "New File…".to_string(),
                SftpMenuAction::NewFile,
            );
            push_sftp_act(&mut items, &mut actions, "Refresh".to_string(), SftpMenuAction::Refresh);

            items.push(NativeMenuItem::Separator);
            if !is_remote && native_menu::supports_trash() {
                let trash_label = if cfg!(target_os = "macos") {
                    "Move to Trash"
                } else {
                    "Move to Recycle Bin"
                };
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    trash_label.to_string(),
                    SftpMenuAction::MoveToTrash,
                );
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Delete Permanently…".to_string(),
                    SftpMenuAction::Delete,
                );
            } else {
                push_sftp_act(&mut items, &mut actions, "Delete…".to_string(), SftpMenuAction::Delete);
            }
        } else {
            if is_remote && !native_menu::read_clipboard_files().is_empty() {
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Paste Files (Upload)".to_string(),
                    SftpMenuAction::PasteFiles,
                );
                items.push(NativeMenuItem::Separator);
            }
            push_sftp_act(
                &mut items,
                &mut actions,
                "New Folder…".to_string(),
                SftpMenuAction::NewFolder,
            );
            push_sftp_act(
                &mut items,
                &mut actions,
                "New File…".to_string(),
                SftpMenuAction::NewFile,
            );
            items.push(NativeMenuItem::Separator);
            push_sftp_act(&mut items, &mut actions, "Refresh".to_string(), SftpMenuAction::Refresh);
        }

        let is_dark = self.theme.is_ui_dark();
        let entry_name_owned = entry_name;
        if let Some(menu_future) = native_menu::popup_context_menu(window, pos, is_dark, items, cx) {
            let task = cx.spawn_in(window, async move |weak, cx| {
                if let Some(chosen_id) = menu_future.await
                    && let Some(action) = actions.into_iter().nth(chosen_id)
                {
                    let _ = cx.update(|window, cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.focused_pane = side;
                                match action {
                                    SftpMenuAction::Transfer => {
                                        if is_remote {
                                            let chosen: Vec<SftpEntry> = this
                                                .filtered_remote_entries()
                                                .into_iter()
                                                .filter(|e| this.remote_selected.contains(&e.name))
                                                .collect();
                                            this.enqueue_remote_entries_for_download(chosen, cx);
                                        } else {
                                            let paths: Vec<PathBuf> = this
                                                .filtered_local_entries()
                                                .into_iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| e.path)
                                                .collect();
                                            this.enqueue_local_paths_for_upload(paths, cx);
                                        }
                                    }
                                    SftpMenuAction::Open => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if entry_is_dir {
                                                if is_remote {
                                                    let next =
                                                        join_remote_path(&this.remote_path, &name);
                                                    this.navigate_remote(next, cx);
                                                } else {
                                                    let next = this.local_path.join(&name);
                                                    this.navigate_local(next, cx);
                                                }
                                            } else if is_remote {
                                                this.open_remote_file_in_os(
                                                    name, None, false, false, false, cx,
                                                );
                                            } else {
                                                let target = this.local_path.join(&name);
                                                native_menu::open_path_with_os(&target, None);
                                            }
                                        }
                                    }
                                    SftpMenuAction::EditAutoUpload => {
                                        if let Some(name) = entry_name_owned.clone()
                                            && is_remote
                                        {
                                            this.open_remote_file_in_os(
                                                name, None, false, false, true, cx,
                                            );
                                        }
                                    }
                                    SftpMenuAction::OpenWith(app_path) => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if is_remote {
                                                this.open_remote_file_in_os(
                                                    name,
                                                    Some(app_path),
                                                    false,
                                                    false,
                                                    false,
                                                    cx,
                                                );
                                            } else {
                                                let target = this.local_path.join(&name);
                                                native_menu::open_path_with_os(
                                                    &target,
                                                    Some(&app_path),
                                                );
                                            }
                                        }
                                    }
                                    SftpMenuAction::OpenWithDialog => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if is_remote {
                                                this.open_remote_file_in_os(
                                                    name, None, false, true, false, cx,
                                                );
                                            } else {
                                                #[cfg(windows)]
                                                {
                                                    let target = this.local_path.join(&name);
                                                    native_menu::open_with_dialog_windows(&target);
                                                }
                                            }
                                        }
                                    }
                                    SftpMenuAction::CopyFiles => {
                                        if !is_remote {
                                            let paths: Vec<PathBuf> = this
                                                .filtered_local_entries()
                                                .into_iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| e.path)
                                                .collect();
                                            if native_menu::write_clipboard_files(&paths) {
                                                this.push_log(
                                                    LogLevel::Info,
                                                    format!(
                                                        "Copied {} local item{} to clipboard",
                                                        paths.len(),
                                                        if paths.len() == 1 { "" } else { "s" }
                                                    ),
                                                );
                                                cx.notify();
                                            }
                                        }
                                    }
                                    SftpMenuAction::PasteFiles => {
                                        if is_remote {
                                            let paths = native_menu::read_clipboard_files();
                                            if !paths.is_empty() {
                                                this.enqueue_local_paths_for_upload(paths, cx);
                                            }
                                        }
                                    }
                                    SftpMenuAction::QuickLook => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if is_remote {
                                                this.open_remote_file_in_os(
                                                    name, None, true, false, false, cx,
                                                );
                                            } else {
                                                #[cfg(target_os = "macos")]
                                                {
                                                    let target = this.local_path.join(&name);
                                                    native_menu::quick_look_path(&target);
                                                }
                                            }
                                        }
                                    }
                                    SftpMenuAction::Rename => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let input = TextFieldState::with_text(name.clone());
                                            input.select_all();
                                            this.dialog = Some(ModalDialog::Rename {
                                                side,
                                                old_name: name,
                                                input,
                                            });
                                            this.dialog_error = None;
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::Chmod => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let cur_mode = this
                                                .remote_entries
                                                .iter()
                                                .find(|e| e.name == name)
                                                .map(|e| e.permissions & 0o7777)
                                                .unwrap_or(0o644);
                                            let input = TextFieldState::with_text(format!(
                                                "{cur_mode:04o}"
                                            ));
                                            input.select_all();
                                            let remote_path =
                                                join_remote_path(&this.remote_path, &name);
                                            this.dialog = Some(ModalDialog::Chmod {
                                                name,
                                                remote_path,
                                                mode: cur_mode,
                                                input,
                                            });
                                            this.dialog_error = None;
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::Reveal => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let target = this.local_path.join(&name);
                                            reveal_in_os_file_manager(&target);
                                        }
                                    }
                                    SftpMenuAction::CopyPath => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let full = if is_remote {
                                                join_remote_path(&this.remote_path, &name)
                                            } else {
                                                this.local_path.join(&name).display().to_string()
                                            };
                                            cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        }
                                    }
                                    SftpMenuAction::NewFolder => {
                                        this.dialog = Some(ModalDialog::NewFolder {
                                            side,
                                            input: TextFieldState::new(),
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                    SftpMenuAction::NewFile => {
                                        this.dialog = Some(ModalDialog::NewFile {
                                            side,
                                            input: TextFieldState::new(),
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                    SftpMenuAction::Refresh => {
                                        if is_remote {
                                            let p = this.remote_path.clone();
                                            this.navigate_remote(p, cx);
                                        } else {
                                            this.refresh_local();
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::MoveToTrash => {
                                        if !is_remote {
                                            let items: Vec<(String, bool, bool)> = this
                                                .local_entries
                                                .iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                                .collect();
                                            this.trash_local_items(items, cx);
                                        }
                                    }
                                    SftpMenuAction::Delete => {
                                        let items: Vec<(String, bool, bool)> = if is_remote {
                                            this.remote_entries
                                                .iter()
                                                .filter(|e| this.remote_selected.contains(&e.name))
                                                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                                .collect()
                                        } else {
                                            this.local_entries
                                                .iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                                .collect()
                                        };
                                        this.prompt_permanent_delete(side, items, window, cx);
                                    }
                                }
                            });
                        }
                    });
                }
            });
            self._menu_task = Some(task);
        }
    }

    pub(super) fn render_context_menu(
        &self,
        menu_state: ContextMenuState,
        _window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let menu_w = 204.0_f32;
        let menu_pos = menu_state.pos;

        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let sep_color = theme.modal_border();
        let danger_fg: Hsla = if theme.is_ui_dark() {
            rgb(0xfca5a5).into()
        } else {
            rgb(0xdc2626).into()
        };
        let danger_hover_bg: Hsla = if theme.is_ui_dark() {
            rgba(0xf8717124).into()
        } else {
            rgba(0xdc262618).into()
        };

        let menu_row = |id: &'static str, label: &str, danger: bool| {
            let label = label.to_string();
            div()
                .id(id)
                .px(px(9.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .cursor_default()
                .text_size(px(12.0))
                .text_color(if danger { danger_fg } else { text_primary })
                .hover(move |h| {
                    if danger {
                        h.bg(danger_hover_bg).text_color(danger_fg)
                    } else {
                        h.bg(hover_bg).text_color(text_primary)
                    }
                })
                .child(label)
        };
        let sep = || div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color);

        let mut card = div()
            .id("sftp-ctx-menu")
            .occlude()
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
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

        match menu_state.side {
            PaneSide::Remote => {
                if let Some(entry_name) = menu_state.entry_name {
                    let open_name = entry_name.clone();
                    let open_with_name = entry_name.clone();
                    let rename_name = entry_name.clone();
                    let chmod_name = entry_name.clone();
                    let copy_name = entry_name.clone();
                    let is_dir = menu_state.entry_is_dir;
                    let sel_count = self.remote_selected.len();
                    let quoted = truncate_menu_name(&entry_name, 30);
                    let dl_label = if sel_count > 1 {
                        format!("Download {sel_count} Items")
                    } else {
                        format!("Download \"{quoted}\"")
                    };

                    card = card
                        .child(
                            menu_row("sftp-ctx-dl", &dl_label, false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    let chosen: Vec<SftpEntry> = this
                                        .filtered_remote_entries()
                                        .into_iter()
                                        .filter(|e| this.remote_selected.contains(&e.name))
                                        .collect();
                                    this.enqueue_remote_entries_for_download(chosen, cx);
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row(
                                "sftp-ctx-open",
                                if is_dir { "Open Folder" } else { "Open" },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    if is_dir {
                                        let next =
                                            join_remote_path(&this.remote_path, &open_name);
                                        this.navigate_remote(next, cx);
                                    } else {
                                        this.open_remote_file_in_os(
                                            open_name.clone(),
                                            None,
                                            false,
                                            false,
                                            false,
                                            cx,
                                        );
                                    }
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    if !is_dir {
                        let edit_auto_name = open_with_name.clone();
                        card = card
                            .child(
                                menu_row("sftp-ctx-edit-auto", "Edit & Auto-Upload", false)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            this.open_remote_file_in_os(
                                                edit_auto_name.clone(),
                                                None,
                                                false,
                                                false,
                                                true,
                                                cx,
                                            );
                                            cx.stop_propagation();
                                        }),
                                    ),
                            )
                            .child(
                                menu_row("sftp-ctx-open-with", "Open With…", false).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        this.open_remote_file_in_os(
                                            open_with_name.clone(),
                                            None,
                                            false,
                                            true,
                                            false,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                ),
                            );
                    }
                    card = card
                        .child(sep())
                        .child(menu_row("sftp-ctx-rename", "Rename…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.context_menu = None;
                                let input = TextFieldState::with_text(rename_name.clone());
                                input.select_all();
                                this.dialog = Some(ModalDialog::Rename {
                                    side: PaneSide::Remote,
                                    old_name: rename_name.clone(),
                                    input,
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            menu_row("sftp-ctx-chmod", "Permissions (chmod)…", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.context_menu = None;
                                        let cur_mode = this
                                            .remote_entries
                                            .iter()
                                            .find(|e| e.name == chmod_name)
                                            .map(|e| e.permissions & 0o7777)
                                            .unwrap_or(0o644);
                                        let input = TextFieldState::with_text(format!(
                                            "{cur_mode:04o}"
                                        ));
                                        input.select_all();
                                        let remote_path =
                                            join_remote_path(&this.remote_path, &chmod_name);
                                        this.dialog = Some(ModalDialog::Chmod {
                                            name: chmod_name.clone(),
                                            remote_path,
                                            mode: cur_mode,
                                            input,
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(
                            menu_row("sftp-ctx-copy-path", "Copy Remote Path", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        let full = join_remote_path(&this.remote_path, &copy_name);
                                        cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(menu_row("sftp-ctx-mkdir", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-newfile", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-refresh", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                let p = this.remote_path.clone();
                                this.navigate_remote(p, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-delete", "Delete…", true).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                let items: Vec<(String, bool, bool)> = this
                                    .remote_entries
                                    .iter()
                                    .filter(|e| this.remote_selected.contains(&e.name))
                                    .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                    .collect();
                                if !items.is_empty() {
                                    this.dialog = Some(ModalDialog::ConfirmDelete {
                                        side: PaneSide::Remote,
                                        items,
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    this.focus_handle.focus(window, cx);
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ));
                } else {
                    card = card
                        .child(menu_row("sftp-ctx-mkdir-bg", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-newfile-bg", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-refresh-bg", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                let p = this.remote_path.clone();
                                this.navigate_remote(p, cx);
                                cx.stop_propagation();
                            }),
                        ));
                }
            }
            PaneSide::Local => {
                if let Some(entry_name) = menu_state.entry_name {
                    let open_name = entry_name.clone();
                    let open_with_name = entry_name.clone();
                    let rename_name = entry_name.clone();
                    let copy_name = entry_name.clone();
                    let reveal_name = entry_name.clone();
                    let is_dir = menu_state.entry_is_dir;
                    let sel_count = self.local_selected.len();
                    let quoted = truncate_menu_name(&entry_name, 30);
                    let ul_label = if sel_count > 1 {
                        format!("Upload {sel_count} Items")
                    } else {
                        format!("Upload \"{quoted}\"")
                    };

                    card = card
                        .child(
                            menu_row("sftp-ctx-ul", &ul_label, false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    let paths: Vec<PathBuf> = this
                                        .filtered_local_entries()
                                        .into_iter()
                                        .filter(|e| this.local_selected.contains(&e.name))
                                        .map(|e| e.path)
                                        .collect();
                                    this.enqueue_local_paths_for_upload(paths, cx);
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row(
                                "sftp-ctx-l-open",
                                if is_dir { "Open Folder" } else { "Open" },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&open_name);
                                    if is_dir {
                                        this.navigate_local(target, cx);
                                    } else {
                                        native_menu::open_path_with_os(&target, None);
                                    }
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    if !is_dir {
                        card = card.child(
                            menu_row("sftp-ctx-l-open-with", "Open With…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&open_with_name);
                                    #[cfg(windows)]
                                    native_menu::open_with_dialog_windows(&target);
                                    #[cfg(not(windows))]
                                    native_menu::open_path_with_os(&target, None);
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    }
                    card = card
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-rename", "Rename…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.context_menu = None;
                                let input = TextFieldState::with_text(rename_name.clone());
                                input.select_all();
                                this.dialog = Some(ModalDialog::Rename {
                                    side: PaneSide::Local,
                                    old_name: rename_name.clone(),
                                    input,
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            menu_row(
                                "sftp-ctx-l-reveal",
                                if cfg!(target_os = "macos") {
                                    "Reveal in Finder"
                                } else if cfg!(windows) {
                                    "Reveal in Explorer"
                                } else {
                                    "Open Containing Folder"
                                },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&reveal_name);
                                    reveal_in_os_file_manager(&target);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            menu_row("sftp-ctx-l-copy-path", "Copy Local Path", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        let full =
                                            this.local_path.join(&copy_name).display().to_string();
                                        cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-mkdir", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Local,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-l-newfile", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Local,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-l-refresh", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                this.refresh_local();
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-delete", "Delete…", true).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                let items: Vec<(String, bool, bool)> = this
                                    .local_entries
                                    .iter()
                                    .filter(|e| this.local_selected.contains(&e.name))
                                    .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                    .collect();
                                if !items.is_empty() {
                                    this.dialog = Some(ModalDialog::ConfirmDelete {
                                        side: PaneSide::Local,
                                        items,
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    this.focus_handle.focus(window, cx);
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ));
                } else {
                    card = card
                        .child(
                            menu_row("sftp-ctx-l-mkdir-bg", "New Folder…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.context_menu = None;
                                    this.dialog = Some(ModalDialog::NewFolder {
                                        side: PaneSide::Local,
                                        input: TextFieldState::new(),
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            menu_row("sftp-ctx-l-newfile-bg", "New File…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.context_menu = None;
                                    this.dialog = Some(ModalDialog::NewFile {
                                        side: PaneSide::Local,
                                        input: TextFieldState::new(),
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row("sftp-ctx-l-refresh-bg", "Refresh", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    this.refresh_local();
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                }
            }
        }

        div()
            .id("sftp-ctx-backdrop")
            .occlude()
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
            // Anchor in window coordinates so the menu opens right at the cursor regardless of
            // the top tab bar or left sidebar, and automatically stays inside window bounds.
            .child(
                anchored()
                    .position(menu_pos)
                    .snap_to_window_with_margin(px(8.0))
                    .child(card),
            )
            .into_any_element()
    }

    pub(super) fn render_path_menu(&self, state: PathMenuState, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_dark = theme.is_ui_dark();
        let side = state.side;
        let is_remote = side == PaneSide::Remote;
        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let sep_color = theme.modal_border();

        let mut card = div()
            .id("sftp-path-menu")
            .occlude()
            .min_w(px(210.0))
            .max_w(px(300.0))
            .p(px(5.0))
            .rounded(px(8.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(1.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

        if is_remote {
            let (_, ancestors) =
                build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                let is_current = idx == 0;
                let nav_target = target_path.clone();
                card = card.child(
                    div()
                        .id(("sftp-pm-r", idx))
                        .px(px(8.0))
                        .py(px(5.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .hover(move |h| h.bg(hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.path_menu = None;
                                this.focused_pane = PaneSide::Remote;
                                if !is_current {
                                    this.navigate_remote(nav_target.clone(), cx);
                                } else {
                                    cx.notify();
                                }
                                this.focus_handle.focus(window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .min_w_0()
                                .child(render_entry_icon(label, true, false, is_dark, false))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .when(is_current, |d| d.font_weight(FontWeight::SEMIBOLD))
                                        .text_color(if is_current {
                                            theme.accent
                                        } else {
                                            text_primary
                                        })
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(sanitize_terminal_text(label)),
                                ),
                        )
                        .when(is_current, |r| {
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
            if let Some(home) = &self.remote_home
                && !ancestors.iter().any(|(_, p)| p == home)
            {
                let home_target = home.clone();
                let home_label = home
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or("~")
                    .to_string();
                card = card
                    .child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color))
                    .child(
                        div()
                            .id("sftp-pm-r-home")
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .hover(move |h| h.bg(hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.path_menu = None;
                                    this.focused_pane = PaneSide::Remote;
                                    this.navigate_remote(home_target.clone(), cx);
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(render_entry_icon(&home_label, true, false, is_dark, false))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(text_primary)
                                    .child(format!("Home ({})", sanitize_terminal_text(&home_label))),
                            ),
                    );
            }
        } else {
            let local_home = dirs::home_dir();
            let (_, ancestors) = build_local_breadcrumbs(&self.local_path, local_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                let is_current = idx == 0;
                let nav_target = target_path.clone();
                card = card.child(
                    div()
                        .id(("sftp-pm-l", idx))
                        .px(px(8.0))
                        .py(px(5.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .hover(move |h| h.bg(hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.path_menu = None;
                                this.focused_pane = PaneSide::Local;
                                if !is_current {
                                    this.navigate_local(nav_target.clone(), cx);
                                } else {
                                    cx.notify();
                                }
                                this.focus_handle.focus(window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .min_w_0()
                                .child(render_entry_icon(label, true, false, is_dark, false))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .when(is_current, |d| d.font_weight(FontWeight::SEMIBOLD))
                                        .text_color(if is_current {
                                            theme.accent
                                        } else {
                                            text_primary
                                        })
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(sanitize_terminal_text(label)),
                                ),
                        )
                        .when(is_current, |r| {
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

            // Quick local places (Home / Desktop / Downloads) not already in current chain.
            let mut shortcuts: Vec<(&'static str, PathBuf)> = Vec::new();
            if let Some(home) = local_home
                && !ancestors.iter().any(|(_, p)| p == &home)
            {
                shortcuts.push(("Home", home));
            }
            if let Some(desktop) = dirs::desktop_dir()
                && desktop.is_dir()
                && desktop != self.local_path
            {
                shortcuts.push(("Desktop", desktop));
            }
            if let Some(dl) = dirs::download_dir()
                && dl.is_dir()
                && dl != self.local_path
            {
                shortcuts.push(("Downloads", dl));
            }
            if !shortcuts.is_empty() {
                card = card.child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color));
                for (s_idx, (label, path)) in shortcuts.into_iter().enumerate() {
                    card = card.child(
                        div()
                            .id(("sftp-pm-l-shortcut", s_idx))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .hover(move |h| h.bg(hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.path_menu = None;
                                    this.focused_pane = PaneSide::Local;
                                    this.navigate_local(path.clone(), cx);
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(render_entry_icon(label, true, false, is_dark, false))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(text_primary)
                                    .child(label),
                            ),
                    );
                }
            }
        }

        // Always offer inline path editing at the bottom of the dropdown.
        card = card
            .child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color))
            .child(
                div()
                    .id("sftp-pm-edit")
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(5.0))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .hover(move |h| h.bg(hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.path_menu = None;
                            this.focused_pane = side;
                            if is_remote {
                                this.remote_path_buf.set_text(this.remote_path.clone());
                                this.remote_path_buf.select_all();
                                this.remote_path_editing = true;
                                this.active_field = ActiveTextField::RemotePath;
                            } else {
                                this.local_path_buf
                                    .set_text(this.local_path.display().to_string());
                                this.local_path_buf.select_all();
                                this.local_path_editing = true;
                                this.active_field = ActiveTextField::LocalPath;
                            }
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(text_primary)
                            .child("Edit Path…"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(if cfg!(target_os = "macos") {
                                "⌘L"
                            } else {
                                "Ctrl+L"
                            }),
                    ),
            );

        div()
            .id("sftp-path-menu-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .cursor_default()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.path_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.path_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(
                anchored()
                    .position(state.pos)
                    .snap_to_window_with_margin(px(8.0))
                    .child(card),
            )
            .into_any_element()
    }

}
