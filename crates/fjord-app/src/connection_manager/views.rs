//! Connection list view, locked-vault prompt, native/fallback context menus, and top-level Render.

use super::*;

/// Crisp 14x14 stacked-server icon for the built-in "All Connections" view.
fn render_all_connections_icon(color: Hsla) -> AnyElement {
    let bar = || {
        div()
            .w(px(13.0))
            .h(px(4.5))
            .rounded(px(1.5))
            .border_1()
            .border_color(color)
            .px(px(2.0))
            .flex()
            .items_center()
            .child(div().w(px(2.0)).h(px(2.0)).rounded_full().bg(color))
    };
    div()
        .flex_none()
        .w(px(15.0))
        .h(px(14.0))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(2.0))
        .child(bar())
        .child(bar())
        .into_any_element()
}

/// Crisp 14x14 tray/unassigned icon for the built-in "Ungrouped" view.
fn render_ungrouped_icon(color: Hsla) -> AnyElement {
    div()
        .flex_none()
        .w(px(15.0))
        .h(px(14.0))
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .w(px(13.0))
                .h(px(10.5))
                .rounded(px(2.5))
                .border_1()
                .border_color(color)
                .flex()
                .items_center()
                .justify_center()
                .child(div().w(px(5.0)).h(px(1.5)).rounded_full().bg(color)),
        )
        .into_any_element()
}

/// Crisp 14x13 vector folder icon for user-created connection groups.
fn render_group_folder_icon(is_dark: bool, is_selected: bool, accent: Hsla) -> AnyElement {
    let (tab_bg, body_bg, body_border): (Hsla, Hsla, Hsla) = if is_selected {
        (accent, accent.opacity(0.72), accent)
    } else if is_dark {
        (
            rgb(0x3b82f6).into(),
            rgb(0x60a5fa).into(),
            rgb(0x3b82f6).into(),
        )
    } else {
        (
            rgb(0x4ba3ee).into(),
            rgb(0x69bdf9).into(),
            rgb(0x479ae4).into(),
        )
    };
    div()
        .flex_none()
        .w(px(15.0))
        .h(px(14.0))
        .flex()
        .flex_col()
        .justify_center()
        .child(
            div()
                .w(px(6.0))
                .h(px(2.5))
                .ml(px(1.0))
                .rounded_t(px(1.5))
                .bg(tab_bg),
        )
        .child(
            div()
                .w(px(13.5))
                .h(px(9.0))
                .ml(px(0.5))
                .rounded(px(2.0))
                .bg(body_bg)
                .border_1()
                .border_color(body_border),
        )
        .into_any_element()
}

impl ConnectionManagerModal {
    pub(super) fn render_input_field(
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
        let masked = matches!(
            field,
            ActiveField::VaultPassphrase | ActiveField::EditPassword
        ) || (field == ActiveField::EditProxy && field_state.text().contains('@'));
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

    pub(super) fn render_locked_state(&self, cx: &mut Context<Self>) -> AnyElement {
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


    pub(super) fn open_context_menu(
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
        let target_mode = self.target;
        let items = match &target {
            ContextMenuTarget::Host(_) => {
                let mut host_items = match target_mode {
                    ConnectionManagerTarget::ReplacePane => vec![
                        NativeMenuItem::action(6, "Connect in This Pane"),
                        NativeMenuItem::action(1, "Connect in New Tab"),
                        NativeMenuItem::action(2, "Open in Split Pane"),
                    ],
                    ConnectionManagerTarget::NewTab {
                        can_connect_in_pane: true,
                    } => vec![
                        NativeMenuItem::action(1, "Connect (New Tab)"),
                        NativeMenuItem::action(6, "Connect in Current Pane"),
                        NativeMenuItem::action(2, "Open in Split Pane"),
                    ],
                    ConnectionManagerTarget::NewTab {
                        can_connect_in_pane: false,
                    } => vec![
                        NativeMenuItem::action(1, "Connect (New Tab)"),
                        NativeMenuItem::action(2, "Open in Split Pane"),
                    ],
                };
                host_items.extend([
                    NativeMenuItem::action(3, "SFTP File Browser"),
                    NativeMenuItem::Separator,
                    NativeMenuItem::action(4, "Edit Connection…"),
                    NativeMenuItem::Separator,
                    NativeMenuItem::action(5, "Delete Connection"),
                ]);
                host_items
            }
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
                        cx.emit(ConnectionManagerEvent::Connect((**host).clone()));
                    }
                    (ContextMenuTarget::Host(host), 6) => {
                        cx.emit(ConnectionManagerEvent::ConnectInPane((**host).clone()));
                    }
                    (ContextMenuTarget::Host(host), 2) => {
                        cx.emit(ConnectionManagerEvent::SplitRight((**host).clone()));
                    }
                    (ContextMenuTarget::Host(host), 3) => {
                        cx.emit(ConnectionManagerEvent::OpenSftp((**host).clone()));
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

    pub(super) fn render_context_menu(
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
            ContextMenuTarget::Host(_) => 224.0_f32,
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
                let host_connect = (*host).clone();
                let host_in_pane = (*host).clone();
                let host_split = (*host).clone();
                let host_sftp = (*host).clone();
                let host_edit = (*host).clone();
                let host_id = host.id;
                let menu = match self.target {
                    ConnectionManagerTarget::ReplacePane => menu
                        .child(
                            menu_row("conn-ctx-in-pane", "Connect in This Pane", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        cx.emit(ConnectionManagerEvent::ConnectInPane(
                                            host_in_pane.clone(),
                                        ));
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(
                            menu_row("conn-ctx-connect", "Connect in New Tab", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        cx.emit(ConnectionManagerEvent::Connect(
                                            host_connect.clone(),
                                        ));
                                        cx.stop_propagation();
                                    }),
                                ),
                        ),
                    ConnectionManagerTarget::NewTab { can_connect_in_pane } => menu
                        .child(
                            menu_row("conn-ctx-connect", "Connect (New Tab)", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        cx.emit(ConnectionManagerEvent::Connect(
                                            host_connect.clone(),
                                        ));
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .when(can_connect_in_pane, |m| {
                            m.child(
                                menu_row("conn-ctx-in-pane", "Connect in Current Pane", false)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.context_menu = None;
                                            cx.emit(ConnectionManagerEvent::ConnectInPane(
                                                host_in_pane.clone(),
                                            ));
                                            cx.stop_propagation();
                                        }),
                                    ),
                            )
                        }),
                };
                menu.child(
                    menu_row("conn-ctx-split", "Open in Split Pane", false).on_mouse_down(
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
            let is_dark = theme.is_ui_dark();

            // Built-in views (separate from user-created groups)
            let mut builtin_rows: Vec<AnyElement> = Vec::new();

            let all_selected = self.group_filter == GroupFilter::All;
            let all_icon_color = if all_selected {
                theme.accent
            } else {
                theme.text_muted
            };
            builtin_rows.push(
                div()
                    .id("conn-group-all")
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(6.0))
                    .bg(if all_selected {
                        theme.button_hover_bg
                    } else {
                        Hsla::from(rgba(0x00000000))
                    })
                    .text_size(px(12.5))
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
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .child(render_all_connections_icon(all_icon_color))
                            .child("All Connections"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(total_count.to_string()),
                    )
                    .into_any_element(),
            );

            if ungrouped_count > 0 || !groups.is_empty() {
                let ungrouped_selected = self.group_filter == GroupFilter::Ungrouped;
                let ungrouped_icon_color = if ungrouped_selected {
                    theme.accent
                } else {
                    theme.text_muted
                };
                builtin_rows.push(
                    div()
                        .id("conn-group-ungrouped")
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .px(px(10.0))
                        .py(px(7.0))
                        .rounded(px(6.0))
                        .bg(if ungrouped_selected {
                            theme.button_hover_bg
                        } else {
                            Hsla::from(rgba(0x00000000))
                        })
                        .text_size(px(12.5))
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
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .min_w_0()
                                .child(render_ungrouped_icon(ungrouped_icon_color))
                                .child("Ungrouped"),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(ungrouped_count.to_string()),
                        )
                        .into_any_element(),
                );
            }

            // User-created groups with folder icons
            let mut group_rows: Vec<AnyElement> = Vec::new();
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
                        .gap(px(6.0))
                        .px(px(10.0))
                        .py(px(7.0))
                        .rounded(px(6.0))
                        .bg(if is_sel {
                            theme.button_hover_bg
                        } else {
                            Hsla::from(rgba(0x00000000))
                        })
                        .text_size(px(12.5))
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
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(render_group_folder_icon(is_dark, is_sel, theme.accent))
                                .child(
                                    div()
                                        .flex_1()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(gname),
                                ),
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
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(count.to_string())
                                .into_any_element()
                        })
                        .into_any_element(),
                );
            }

            let left_rail = div()
                .flex_none()
                .w(px(228.0))
                .h_full()
                .flex()
                .flex_col()
                .border_r_1()
                .border_color(theme.modal_border())
                .bg(theme.chrome_bg)
                // Built-in views (All Connections / Ungrouped)
                .child(
                    div()
                        .px(px(10.0))
                        .pt(px(14.0))
                        .pb(px(10.0))
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .children(builtin_rows),
                )
                // Visual separator between built-in views and user-created groups
                .child(div().h(px(1.0)).mx(px(12.0)).bg(theme.modal_border()))
                // User-created Groups section header
                .child(
                    div()
                        .px(px(14.0))
                        .pt(px(12.0))
                        .pb(px(6.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(10.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_muted)
                                .child("GROUPS"),
                        )
                        .child(
                            div()
                                .id("conn-groups-header-add")
                                .w(px(20.0))
                                .h(px(20.0))
                                .rounded(px(4.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(13.0))
                                .text_color(theme.text_muted)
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
                                .child("+"),
                        ),
                )
                .child(
                    div()
                        .id("conn-groups-scroll")
                        .flex_1()
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .px(px(10.0))
                        .pb(px(10.0))
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .when(group_rows.is_empty(), |el| {
                            el.child(
                                div()
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("No groups yet"),
                            )
                        })
                        .children(group_rows),
                )
                .child(
                    div()
                        .p(px(12.0))
                        .border_t_1()
                        .border_color(theme.modal_border())
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("conn-add-group-btn")
                                .h(px(30.0))
                                .px(px(10.0))
                                .rounded(px(6.0))
                                .bg(theme.modal_card_bg())
                                .border_1()
                                .border_color(theme.modal_border())
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(12.0))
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
                                            if matches!(
                                                this.target,
                                                ConnectionManagerTarget::ReplacePane
                                            ) {
                                                cx.emit(ConnectionManagerEvent::ConnectInPane(
                                                    host_connect.clone(),
                                                ));
                                            } else {
                                                cx.emit(ConnectionManagerEvent::Connect(
                                                    host_connect.clone(),
                                                ));
                                            }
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
                                            ContextMenuTarget::Host(Box::new(host_ctx.clone())),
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
                                    let host_new_tab_btn = host.clone();
                                    let host_in_pane_btn = host.clone();
                                    let replace_mode = matches!(
                                        self.target,
                                        ConnectionManagerTarget::ReplacePane
                                    );
                                    let can_in_pane = matches!(
                                        self.target,
                                        ConnectionManagerTarget::NewTab {
                                            can_connect_in_pane: true
                                        }
                                    );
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
                                                        if replace_mode {
                                                            cx.emit(
                                                                ConnectionManagerEvent::ConnectInPane(
                                                                    host_connect_btn.clone(),
                                                                ),
                                                            );
                                                        } else {
                                                            cx.emit(
                                                                ConnectionManagerEvent::Connect(
                                                                    host_connect_btn.clone(),
                                                                ),
                                                            );
                                                        }
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child(if replace_mode {
                                                    "Connect Here"
                                                } else {
                                                    "Connect"
                                                }),
                                        )
                                        .when(replace_mode, |row| {
                                            row.child(
                                                div()
                                                    .id(("conn-btn-new-tab", idx))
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
                                                                ConnectionManagerEvent::Connect(
                                                                    host_new_tab_btn.clone(),
                                                                ),
                                                            );
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("New Tab"),
                                            )
                                        })
                                        .when(can_in_pane, |row| {
                                            row.child(
                                                div()
                                                    .id(("conn-btn-in-pane", idx))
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
                                                                ConnectionManagerEvent::ConnectInPane(
                                                                    host_in_pane_btn.clone(),
                                                                ),
                                                            );
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("In Pane"),
                                            )
                                        })
                                        .when(!replace_mode, |row| {
                                            row.child(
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
                                                    .child("Split Pane"),
                                            )
                                        })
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
                        .min_w_0()
                        .overflow_hidden()
                        .child(
                            div()
                                .px(px(28.0))
                                .py(px(14.0))
                                .border_b_1()
                                .border_color(theme.modal_border())
                                .child(
                                    div()
                                        .w_full()
                                        .max_w(px(920.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .child(
                                            div().flex_1().min_w_0().child(render_text_field(
                                                "conn-search-box",
                                                &self.search_buf,
                                                "Search connections, hostname, user, or tag…",
                                                search_active,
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
                                                .px(px(14.0))
                                                .h(px(34.0))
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
                                .overflow_y_scroll()
                                .restrict_scroll_to_axis()
                                .px(px(28.0))
                                .py(px(18.0))
                                .child(
                                    div()
                                        .w_full()
                                        .max_w(px(920.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(8.0))
                                        .children(rows),
                                )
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
                                        .px(px(28.0))
                                        .py(px(9.0))
                                        .border_t_1()
                                        .border_color(theme.modal_border())
                                        .text_size(px(11.5))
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
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(left_rail)
                .child(right_panel)
                .into_any_element()
        };

        let breadcrumb_title: String = if !unlocked {
            "Locked".to_string()
        } else {
            match &self.view {
                ManagerView::Editor { editing_id: Some(_) } => "Edit Connection".to_string(),
                ManagerView::Editor { editing_id: None } => "New Connection".to_string(),
                ManagerView::List => match self.group_filter {
                    GroupFilter::All => "All Connections".to_string(),
                    GroupFilter::Ungrouped => "Ungrouped".to_string(),
                    GroupFilter::Group(gid) => group_names
                        .get(&gid)
                        .cloned()
                        .unwrap_or_else(|| "Group".to_string()),
                },
            }
        };

        div()
            .id("conn-mgr-full-view")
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
            .relative()
            .size_full()
            .bg(theme.modal_bg())
            .font_family(ui_font)
            .flex()
            .flex_col()
            // Full-width Header matching Settings full view
            .child(
                div()
                    .flex_none()
                    .h(px(52.0))
                    .px(px(24.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_b_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .text_color(theme.text_primary)
                                    .child("Connection Manager"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_muted)
                                    .child("/"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_secondary)
                                    .child(breadcrumb_title),
                            )
                            .child(
                                div()
                                    .ml(px(4.0))
                                    .px(px(7.0))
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
                            )
                            .when(
                                matches!(self.target, ConnectionManagerTarget::ReplacePane),
                                |row| {
                                    row.child(
                                        div()
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.accent.opacity(0.16))
                                            .border_1()
                                            .border_color(theme.accent.opacity(0.45))
                                            .text_size(px(10.5))
                                            .text_color(theme.accent)
                                            .child("Connect in This Pane"),
                                    )
                                },
                            ),
                    )
                    .child(
                        div()
                            .id("conn-mgr-close")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .text_size(px(12.0))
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
                            .child("Close"),
                    ),
            )
            .child(body)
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
