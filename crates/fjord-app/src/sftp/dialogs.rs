//! SFTP modal dialogs (New Folder, New File, Rename, Permissions/chmod, Delete, Transfer Conflict).

use super::*;

impl SftpBrowserView {
    pub(super) fn submit_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.dialog.clone() else {
            return;
        };
        match dialog {
            ModalDialog::NewFolder { side, input } => {
                let raw = input.text();
                let name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let target = self.local_path.join(&name);
                        match std::fs::create_dir(&target) {
                            Ok(()) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL MKDIR {}", target.display()),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Could not create folder: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let target = join_remote_path(&self.remote_path, &name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let target_log = target.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.mkdir_and_list_blocking(target, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("MKDIR {target_log}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("MKDIR {target_log} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::NewFile { side, input } => {
                let raw = input.text();
                let name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let target = self.local_path.join(&name);
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        match opts.open(&target) {
                            Ok(_) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL NEW FILE {}", target.display()),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Could not create file: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let target = join_remote_path(&self.remote_path, &name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let target_log = target.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.create_empty_file_and_list_blocking(target, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("NEW FILE {target_log}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("NEW FILE {target_log} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::Rename {
                side,
                old_name,
                input,
            } => {
                let raw = input.text();
                let new_name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                if new_name == old_name {
                    self.dialog = None;
                    self.dialog_error = None;
                    self.active_field = ActiveTextField::None;
                    cx.notify();
                    return;
                }
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let old_path = self.local_path.join(&old_name);
                        let new_path = self.local_path.join(&new_name);
                        if local_rename_would_clobber(&old_path, &new_path) {
                            let msg = format!(
                                "Rename failed: \"{}\" already exists",
                                sanitize_terminal_text(&new_name)
                            );
                            self.local_error = Some(msg.clone());
                            self.push_log(LogLevel::Error, msg);
                            cx.notify();
                            return;
                        }
                        match std::fs::rename(&old_path, &new_path) {
                            Ok(()) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL RENAME {old_name} -> {new_name}"),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Rename failed: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let old_path = join_remote_path(&self.remote_path, &old_name);
                        let new_path = join_remote_path(&self.remote_path, &new_name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.rename_and_list_blocking(old_path, new_path, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("RENAME {old_name} -> {new_name}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("RENAME {old_name} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::Chmod {
                name,
                remote_path,
                mode,
                input,
            } => {
                let raw = input.text();
                let parsed_mode = if raw.trim().is_empty() {
                    mode
                } else {
                    match parse_octal_mode(&raw) {
                        Some(m) => m,
                        None => {
                            self.dialog_error =
                                Some("Enter a valid octal mode (e.g. 0644 or 0755)".to_string());
                            cx.notify();
                            return;
                        }
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                self.remote_loading = true;
                self.remote_error = None;
                cx.notify();

                let list_dir = self.remote_path.clone();
                let session = self.browse_session.clone();
                let task = cx.spawn(async move |weak, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            session.chmod_and_list_blocking(remote_path, parsed_mode, list_dir)
                        })
                        .await;
                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.remote_loading = false;
                                match res {
                                    Ok(listing) => {
                                        this.remote_path = listing.path;
                                        this.remote_entries = listing.entries;
                                        this.remote_view_dirty = true;
                                        this.push_log(
                                            LogLevel::Success,
                                            format!("CHMOD {:04o} {name}", parsed_mode),
                                        );
                                    }
                                    Err(err) => {
                                        this.remote_error = Some(err.clone());
                                        this.push_log(
                                            LogLevel::Error,
                                            format!("CHMOD {name} failed: {err}"),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._remote_task = Some(task);
            }
            ModalDialog::ConfirmDelete { side, items } => {
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                self.execute_permanent_delete(side, items, cx);
            }
        }
    }

    pub(super) fn execute_permanent_delete(
        &mut self,
        side: PaneSide,
        items: Vec<(String, bool, bool)>,
        cx: &mut Context<Self>,
    ) {
        if items.is_empty() {
            return;
        }
        match side {
            PaneSide::Local => {
                let mut deleted = 0usize;
                for (name, is_dir, is_symlink) in items {
                    let target = self.local_path.join(&name);
                    let res = if is_dir && !is_symlink {
                        std::fs::remove_dir_all(&target)
                    } else {
                        std::fs::remove_file(&target)
                    };
                    match res {
                        Ok(()) => {
                            deleted += 1;
                        }
                        Err(err) => {
                            let msg = format!("Delete {name} failed: {err}");
                            self.local_error = Some(msg.clone());
                            self.push_log(LogLevel::Error, msg);
                        }
                    }
                }
                if deleted > 0 {
                    self.push_log(
                        LogLevel::Success,
                        format!(
                            "LOCAL DELETE ({deleted} item{})",
                            if deleted == 1 { "" } else { "s" }
                        ),
                    );
                }
                self.local_selected.clear();
                self.refresh_local();
                cx.notify();
            }
            PaneSide::Remote => {
                let base = self.remote_path.clone();
                let list_dir = self.remote_path.clone();
                self.remote_loading = true;
                self.remote_error = None;
                self.remote_selected.clear();
                cx.notify();

                let session = self.browse_session.clone();
                let targets: Vec<(String, bool, bool)> = items
                    .into_iter()
                    .map(|(name, is_dir, is_symlink)| {
                        (join_remote_path(&base, &name), is_dir, is_symlink)
                    })
                    .collect();
                let task = cx.spawn(async move |weak, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            session.delete_entries_and_list_blocking(targets, list_dir)
                        })
                        .await;
                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.remote_loading = false;
                                match res {
                                    Ok((deleted, errors, listing)) => {
                                        this.remote_path = listing.path;
                                        this.remote_entries = listing.entries;
                                        this.remote_view_dirty = true;
                                        if deleted > 0 {
                                            this.push_log(
                                                LogLevel::Success,
                                                format!(
                                                    "DELETE ({deleted} remote item{})",
                                                    if deleted == 1 { "" } else { "s" }
                                                ),
                                            );
                                        }
                                        if !errors.is_empty() {
                                            let summary = errors.join("; ");
                                            this.remote_error = Some(summary.clone());
                                            this.push_log(
                                                LogLevel::Error,
                                                format!("DELETE failed: {summary}"),
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        this.remote_error = Some(err.clone());
                                        this.push_log(
                                            LogLevel::Error,
                                            format!("DELETE failed: {err}"),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._remote_task = Some(task);
            }
        }
    }

    pub(super) fn trash_local_items(
        &mut self,
        items: Vec<(String, bool, bool)>,
        cx: &mut Context<Self>,
    ) {
        if items.is_empty() {
            return;
        }
        let mut trashed = 0usize;
        for (name, _, _) in items {
            let target = self.local_path.join(&name);
            match native_menu::trash_path(&target) {
                Ok(()) => {
                    trashed += 1;
                }
                Err(err) => {
                    let msg = format!("Move {name} to Trash failed: {err}");
                    self.local_error = Some(msg.clone());
                    self.push_log(LogLevel::Error, msg);
                }
            }
        }
        if trashed > 0 {
            let bin = if cfg!(target_os = "macos") {
                "Trash"
            } else {
                "Recycle Bin"
            };
            self.push_log(
                LogLevel::Success,
                format!(
                    "LOCAL TRASH ({trashed} item{} moved to {bin})",
                    if trashed == 1 { "" } else { "s" }
                ),
            );
        }
        self.local_selected.clear();
        self.refresh_local();
        cx.notify();
    }

    /// Show a native OS confirmation alert (`NSAlert` / `TaskDialogIndirect`) before permanently
    /// deleting files or folders.
    pub(super) fn prompt_permanent_delete(
        &mut self,
        side: PaneSide,
        items: Vec<(String, bool, bool)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if items.is_empty() {
            return;
        }
        let side_word = match side {
            PaneSide::Remote => "remote",
            PaneSide::Local => "local",
        };
        let message = if items.len() == 1 {
            let (ref name, is_dir, is_symlink) = items[0];
            let kind = if is_dir && !is_symlink {
                "folder"
            } else {
                "file"
            };
            format!(
                "Permanently delete {side_word} {kind} \"{}\"?",
                sanitize_terminal_text(name)
            )
        } else {
            format!("Permanently delete {} {side_word} items?", items.len())
        };
        let detail = if side == PaneSide::Remote {
            "This cannot be undone. Non-empty folders and all contents inside them will be deleted from the remote server."
        } else {
            "This bypasses the Trash/Recycle Bin and cannot be undone."
        };
        let rx = window.prompt(
            gpui::PromptLevel::Warning,
            &message,
            Some(detail),
            &[
                gpui::PromptButton::ok("Delete Permanently"),
                gpui::PromptButton::cancel("Cancel"),
            ],
            cx,
        );
        let task_id = self.alloc_bg_task_id();
        let task = cx.spawn(async move |weak, cx| {
            let confirmed = matches!(rx.await, Ok(0));
            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.bg_tasks.remove(&task_id);
                        if confirmed {
                            this.execute_permanent_delete(side, items, cx);
                        }
                    });
                }
            });
        });
        self.bg_tasks.insert(task_id, task);
    }


    pub(super) fn render_dialog(&self, dialog: ModalDialog, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let weak = cx.entity().downgrade();
        let dialog_err = self.dialog_error.clone();
        let active = self.active_field == ActiveTextField::DialogInput;

        let inner: AnyElement = match dialog {
            ModalDialog::NewFolder { side, input } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("New {loc} Folder"),
                    "Enter a folder name.",
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "Folder name",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Create Folder",
                    false,
                    cx,
                )
            }
            ModalDialog::NewFile { side, input } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("New {loc} File"),
                    "Enter a filename.",
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "filename.txt",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Create File",
                    false,
                    cx,
                )
            }
            ModalDialog::Rename {
                side,
                old_name,
                input,
            } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("Rename {loc} Entry"),
                    format!("Renaming {}", sanitize_terminal_text(&old_name)),
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "New name",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Rename",
                    false,
                    cx,
                )
            }
            ModalDialog::Chmod {
                name, mode, input, ..
            } => {
                let bit_btn = |label: &'static str, bit: u32| {
                    let on = (mode & bit) != 0;
                    div()
                        .id(SharedString::from(format!("sftp-chmod-{bit:o}")))
                        .w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(5.0))
                        .border_1()
                        .border_color(if on { theme.accent } else { theme.modal_border() })
                        .bg(if on {
                            theme.accent.opacity(0.22)
                        } else {
                            theme.modal_input_bg()
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(11.0))
                        .text_color(if on {
                            theme.accent
                        } else {
                            theme.text_muted
                        })
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                if let Some(ModalDialog::Chmod { mode, input, .. }) =
                                    &mut this.dialog
                                {
                                    *mode ^= bit;
                                    input.set_text(format!("{:04o}", *mode));
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child(label)
                };

                let perms_grid = div()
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
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Owner"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o400))
                                    .child(bit_btn("W", 0o200))
                                    .child(bit_btn("X", 0o100)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Group"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o040))
                                    .child(bit_btn("W", 0o020))
                                    .child(bit_btn("X", 0o010)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Other"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o004))
                                    .child(bit_btn("W", 0o002))
                                    .child(bit_btn("X", 0o001)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .pt(px(4.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!("Octal ({})", format_unix_mode(mode))),
                            )
                            .child(div().w(px(96.0)).child(render_text_field(
                                "sftp-chmod-octal",
                                &input,
                                "0755",
                                active,
                                self.dialog_input_style(&theme),
                                move |window, cx| {
                                    if let Some(e) = weak.upgrade() {
                                        e.update(cx, |this, cx| {
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            ))),
                    )
                    .into_any_element();

                self.dialog_shell(
                    "Change Permissions".to_string(),
                    sanitize_terminal_text(&name),
                    Some(perms_grid),
                    dialog_err,
                    "Apply chmod",
                    false,
                    cx,
                )
            }
            ModalDialog::ConfirmDelete { side, items } => {
                let loc = if side == PaneSide::Remote {
                    "remote"
                } else {
                    "local"
                };
                let has_dir = items.iter().any(|(_, is_dir, is_link)| *is_dir && !*is_link);
                let desc = if items.len() == 1 {
                    let (name, is_dir, is_link) = &items[0];
                    if *is_dir && !*is_link {
                        format!(
                            "Permanently delete {loc} folder `{}` and all of its contents? This cannot be undone.",
                            sanitize_terminal_text(name)
                        )
                    } else {
                        format!(
                            "Permanently delete {loc} item `{}`? This cannot be undone.",
                            sanitize_terminal_text(name)
                        )
                    }
                } else if has_dir {
                    format!(
                        "Permanently delete {} {loc} items (including folders and their contents)? This cannot be undone.",
                        items.len()
                    )
                } else {
                    format!(
                        "Permanently delete {} {loc} items? This cannot be undone.",
                        items.len()
                    )
                };
                self.dialog_shell(
                    "Confirm Delete".to_string(),
                    desc,
                    None,
                    dialog_err,
                    "Delete",
                    true,
                    cx,
                )
            }
        };

        div()
            .id("sftp-dialog-backdrop")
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
                    this.dialog = None;
                    this.dialog_error = None;
                    this.active_field = ActiveTextField::None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(inner)
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn dialog_shell(
        &self,
        title: String,
        subtitle: impl Into<String>,
        body: Option<AnyElement>,
        error: Option<String>,
        submit_label: &'static str,
        danger: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        div()
            .id("sftp-dialog-card")
            .w(px(400.0))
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
                    .gap(px(4.0))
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
                            .child(subtitle.into()),
                    ),
            )
            .when_some(body, |card, el| card.child(el))
            .when_some(error, |card, err| {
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
                            .id("sftp-dialog-cancel")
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
                                    this.dialog = None;
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Cancel"),
                    )
                    .child(
                        div()
                            .id("sftp-dialog-submit")
                            .px(px(14.0))
                            .h(px(30.0))
                            .rounded(px(6.0))
                            .bg(if danger {
                                Hsla::from(rgb(0xe06c75))
                            } else {
                                theme.accent
                            })
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(if danger {
                                Hsla::from(rgb(0x0b0e14))
                            } else {
                                theme.accent_fg
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.submit_dialog(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(submit_label),
                    ),
            )
            .into_any_element()
    }

    pub(super) fn render_conflict_modal(&self, info: ConflictInfo, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let apply_all = self.conflict_apply_all;
        let item_id = info.item_id;
        let src_label = match info.direction {
            TransferDirection::Upload => "Local source",
            TransferDirection::Download => "Remote source",
        };
        let dst_label = match info.direction {
            TransferDirection::Upload => "Existing remote",
            TransferDirection::Download => "Existing local",
        };
        let src_size = info
            .source_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        let dst_size = info
            .dest_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        let src_date = format_sftp_mtime(info.source_mtime, &self.prefs.date_format);
        let dst_date = format_sftp_mtime(info.dest_mtime, &self.prefs.date_format);

        let action_btn = |id: &'static str,
                          label: &'static str,
                          policy: TransferConflictPolicy,
                          primary: bool| {
            div()
                .id(id)
                .px(px(10.0))
                .h(px(28.0))
                .rounded(px(6.0))
                .bg(if primary {
                    theme.accent
                } else {
                    theme.tab_hover_bg
                })
                .flex()
                .items_center()
                .text_size(px(11.5))
                .text_color(if primary {
                    theme.accent_fg
                } else {
                    theme.text_primary
                })
                .cursor_pointer()
                .hover(|h| {
                    if primary {
                        h.opacity(0.9)
                    } else {
                        h.bg(theme.button_hover_bg)
                    }
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.apply_conflict_decision(item_id, policy, this.conflict_apply_all, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(label)
        };

        div()
            .id("sftp-conflict-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .bg(rgba(0x00000088))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .id("sftp-conflict-card")
                    .w(px(500.0))
                    .p(px(18.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(theme.text_primary)
                                    .child("Destination File Already Exists"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(sanitize_terminal_text(&info.file_name)),
                            ),
                    )
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(10.0))
                                    .child(div().text_color(theme.text_muted).child(src_label))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .child(div().text_color(theme.text_primary).child(src_size))
                                            .child(div().text_color(theme.text_muted).child(src_date)),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(10.0))
                                    .child(div().text_color(theme.text_muted).child(dst_label))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .child(div().text_color(theme.text_primary).child(dst_size))
                                            .child(div().text_color(theme.text_muted).child(dst_date)),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-conflict-apply-all")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.conflict_apply_all = !this.conflict_apply_all;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .border_1()
                                    .border_color(if apply_all {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .bg(if apply_all {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .text_color(theme.accent_fg)
                                    .when(apply_all, |b| b.child("✓")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Apply choice to all remaining conflicts in queue"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_end()
                            .gap(px(6.0))
                            .pt(px(2.0))
                            .child(action_btn(
                                "sftp-conflict-skip",
                                "Skip",
                                TransferConflictPolicy::Skip,
                                false,
                            ))
                            .child(action_btn(
                                "sftp-conflict-rename",
                                "Keep Both",
                                TransferConflictPolicy::Rename,
                                false,
                            ))
                            .child(action_btn(
                                "sftp-conflict-if-newer",
                                "If Newer",
                                TransferConflictPolicy::OverwriteIfNewer,
                                false,
                            ))
                            .child(action_btn(
                                "sftp-conflict-if-diff",
                                "If Diff / Newer",
                                TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer,
                                false,
                            ))
                            .when(info.can_resume, |row| {
                                row.child(action_btn(
                                    "sftp-conflict-resume",
                                    "Resume",
                                    TransferConflictPolicy::Resume,
                                    true,
                                ))
                            })
                            .child(action_btn(
                                "sftp-conflict-overwrite",
                                "Overwrite",
                                TransferConflictPolicy::Overwrite,
                                !info.can_resume,
                            )),
                    ),
            )
            .into_any_element()
    }

    pub(super) fn dialog_input_style(&self, theme: &Theme) -> TextFieldStyle {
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
        }
    }
}


