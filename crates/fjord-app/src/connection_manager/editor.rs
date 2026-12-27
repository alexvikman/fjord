//! Connection profile creation & editing form (host, port, group, tags, jump host, SSH agent key).

use super::*;

impl ConnectionManagerModal {
    pub(super) fn render_editor(&self, groups: &[HostGroup], cx: &mut Context<Self>) -> AnyElement {
        let theme = &self.theme;
        let editing_id = match self.view {
            ManagerView::Editor { editing_id } => editing_id,
            ManagerView::List => None,
        };
        let is_editing = editing_id.is_some();

        let all_hosts = self.sidebar.read(cx).snapshot().hosts.clone();
        let jump_candidates: Vec<(Option<Uuid>, String)> = std::iter::once((
            None,
            "Direct (No Jump Host)".to_string(),
        ))
        .chain(
            all_hosts
                .iter()
                .filter(|h| Some(h.id) != editing_id)
                .map(|h| (Some(h.id), format!("{} ({})", h.name, h.display_target()))),
        )
        .collect();
        let selected_jump_label = jump_candidates
            .iter()
            .find(|(id, _)| *id == self.edit_jump_host_id)
            .map(|(_, lbl)| lbl.clone())
            .unwrap_or_else(|| "Direct (No Jump Host)".to_string());

        let selected_group_name = self
            .edit_group_id
            .and_then(|gid| groups.iter().find(|g| g.id == gid))
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "None (Ungrouped)".to_string());

        let group_dropdown_open = self.open_dropdown == Some(EditorDropdown::Group);
        let ssh_key_dropdown_open = self.open_dropdown == Some(EditorDropdown::SshKey);
        let jump_dropdown_open = self.open_dropdown == Some(EditorDropdown::JumpHost);
        let scheme_dropdown_open = self.open_dropdown == Some(EditorDropdown::ColorScheme);
        let selected_scheme_label = self
            .edit_color_scheme
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Default (Follow App)")
            .to_string();
        let group_options: Vec<(Option<Uuid>, String)> = std::iter::once((
            None,
            "None (Ungrouped)".to_string(),
        ))
        .chain(groups.iter().map(|g| (Some(g.id), g.name.clone())))
        .collect();

        let vault_keys = self.sidebar.read(cx).snapshot().ssh_keys.clone();
        let selected_ssh_key_display = if let Some(vk_id) = self.edit_vault_key_id {
            if let Some(vk) = vault_keys.iter().find(|k| k.id == vk_id) {
                format!("Vault: {} ({})", vk.name, vk.algorithm)
            } else {
                "Vault Key (Deleted)".to_string()
            }
        } else {
            match self.edit_ssh_key_fp.as_deref() {
                None => "Auto (All SSH Agent Keys)".to_string(),
                Some(fp) => {
                    if let Some(found) = self.agent_keys.iter().find(|k| k.fingerprint == fp) {
                        format!("{} ({})", found.display_label(), found.algorithm)
                    } else if let Some(lbl) =
                        self.edit_ssh_key_label.as_deref().filter(|s| !s.is_empty())
                    {
                        lbl.to_string()
                    } else {
                        fp.to_string()
                    }
                }
            }
        };
        let pinned_key_missing = self.edit_vault_key_id.is_none()
            && self
                .edit_ssh_key_fp
                .as_deref()
                .is_some_and(|fp| !self.agent_keys.iter().any(|k| k.fingerprint == fp));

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
                            .max_w(px(760.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(theme.text_primary)
                                    .child(if is_editing {
                                        "Edit Connection"
                                    } else {
                                        "New SSH Connection"
                                    }),
                            )
                            .child(
                                div()
                                    .id("conn-editor-back")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(theme.modal_card_bg())
                                    .border_1()
                                    .border_color(theme.modal_border())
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
                                            this.edit_password.zeroize();
                                            this.edit_proxy.zeroize();
                                            this.edit_env.zeroize();
                                            this.edit_port_forwards.zeroize();
                                            this.edit_startup_command.zeroize();
                                            this.view = ManagerView::List;
                                            this.active_field = ActiveField::None;
                                            this.open_dropdown = None;
                                            this.error = None;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Back to list"),
                            ),
                    ),
            )
            .child(
                div()
                    .id("conn-editor-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
                    .px(px(28.0))
                    .py(px(20.0))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(760.0))
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                    .child(self.render_input_field(
                        "conn-edit-name",
                        "Display Name",
                        &self.edit_name,
                        "e.g. Production API (optional — defaults to hostname)",
                        ActiveField::EditName,
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(div().flex_1().child(self.render_input_field(
                                "conn-edit-host",
                                "Hostname or IP *",
                                &self.edit_hostname,
                                "prod.example.com or 10.0.0.5",
                                ActiveField::EditHostname,
                                cx,
                            )))
                            .child(div().w(px(110.0)).child(self.render_input_field(
                                "conn-edit-port",
                                "Port",
                                &self.edit_port,
                                "22",
                                ActiveField::EditPort,
                                cx,
                            ))),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(div().flex_1().child(self.render_input_field(
                                "conn-edit-user",
                                "Username",
                                &self.edit_username,
                                "root / deploy (defaults to system user)",
                                ActiveField::EditUsername,
                                cx,
                            )))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Group"),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .child(
                                                div()
                                                    .id("conn-edit-group-select")
                                                    .h(px(32.0))
                                                    .px(px(10.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.modal_input_bg())
                                                    .border_1()
                                                    .border_color(if group_dropdown_open {
                                                        theme.accent
                                                    } else {
                                                        theme.modal_border()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .cursor_pointer()
                                                    .hover(|h| h.border_color(theme.accent))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.active_field = ActiveField::None;
                                                            this.open_dropdown = if this.open_dropdown
                                                                == Some(EditorDropdown::Group)
                                                            {
                                                                None
                                                            } else {
                                                                Some(EditorDropdown::Group)
                                                            };
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(12.5))
                                                            .text_color(theme.text_primary)
                                                            .child(selected_group_name),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child(if group_dropdown_open {
                                                                "▴"
                                                            } else {
                                                                "▾"
                                                            }),
                                                    ),
                                            )
                                            .when(group_dropdown_open, |wrap| {
                                                let mut list = div()
                                                    .id("conn-edit-group-menu-list")
                                                    .max_h(px(200.0))
                                                    .overflow_y_scroll().restrict_scroll_to_axis()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0));
                                                for (idx, (gid, label)) in
                                                    group_options.iter().enumerate()
                                                {
                                                    let selected = *gid == self.edit_group_id;
                                                    let gid_copy = *gid;
                                                    list = list.child(
                                                        div()
                                                            .id(("conn-group-opt", idx))
                                                            .px(px(8.0))
                                                            .py(px(5.0))
                                                            .rounded(px(4.0))
                                                            .bg(if selected {
                                                                theme.button_hover_bg
                                                            } else {
                                                                gpui::transparent_black()
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .text_size(px(12.0))
                                                            .text_color(if selected {
                                                                theme.text_primary
                                                            } else {
                                                                theme.text_secondary
                                                            })
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.edit_group_id =
                                                                            gid_copy;
                                                                        this.open_dropdown = None;
                                                                        cx.notify();
                                                                        cx.stop_propagation();
                                                                    },
                                                                ),
                                                            )
                                                            .child(label.clone())
                                                            .when(selected, |r| {
                                                                r.child(
                                                                    div()
                                                                        .text_size(px(11.0))
                                                                        .text_color(theme.accent)
                                                                        .child("✓"),
                                                                )
                                                            }),
                                                    );
                                                }
                                                if group_options.len() == 1 {
                                                    list = list.child(
                                                        div()
                                                            .px(px(8.0))
                                                            .py(px(4.0))
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child("No groups created yet"),
                                                    );
                                                }
                                                let menu = div()
                                                    .id("conn-edit-group-menu")
                                                    .occlude()
                                                    .absolute()
                                                    .top(px(36.0))
                                                    .left_0()
                                                    .right_0()
                                                    .p(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.tab_active_bg)
                                                    .border_1()
                                                    .border_color(theme.modal_border())
                                                    .shadow_lg()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        |_, _, cx| {
                                                            cx.stop_propagation();
                                                        },
                                                    )
                                                    .child(list)
                                                    .child(
                                                        div()
                                                            .id("conn-group-opt-create")
                                                            .mt(px(2.0))
                                                            .pt(px(5.0))
                                                            .px(px(8.0))
                                                            .pb(px(4.0))
                                                            .border_t_1()
                                                            .border_color(theme.modal_border())
                                                            .rounded(px(4.0))
                                                            .text_size(px(11.5))
                                                            .text_color(theme.accent)
                                                            .cursor_pointer()
                                                            .hover(|h| h.bg(theme.button_hover_bg))
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.open_dropdown = None;
                                                                    this.group_dialog =
                                                                        Some(GroupDialog::Create);
                                                                    this.new_group_buf.clear();
                                                                    this.error = None;
                                                                    this.active_field =
                                                                        ActiveField::NewGroup;
                                                                    cx.notify();
                                                                    cx.stop_propagation();
                                                                }),
                                                            )
                                                            .child("+ New Group…"),
                                                    );
                                                wrap.child(deferred(menu).with_priority(10))
                                            }),
                                    ),
                            ),
                    )
                    // SSH Key selector (1Password / local SSH Agent keys)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("SSH Key (1Password / SSH Agent)"),
                                    )
                                    .when(!self.agent_keys.is_empty(), |row| {
                                        row.child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!(
                                                    "{} {} available",
                                                    self.agent_keys.len(),
                                                    if self.agent_keys.len() == 1 {
                                                        "key"
                                                    } else {
                                                        "keys"
                                                    }
                                                )),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .relative()
                                    .child(
                                        div()
                                            .id("conn-edit-ssh-key-select")
                                            .h(px(32.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(theme.modal_input_bg())
                                            .border_1()
                                            .border_color(if ssh_key_dropdown_open {
                                                theme.accent
                                            } else {
                                                theme.modal_border()
                                            })
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.0))
                                            .cursor_pointer()
                                            .hover(|h| h.border_color(theme.accent))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.active_field = ActiveField::None;
                                                    let opening = this.open_dropdown
                                                        != Some(EditorDropdown::SshKey);
                                                    this.open_dropdown = if opening {
                                                        if this.agent_keys.is_empty()
                                                            && !this.agent_keys_loading
                                                        {
                                                            this.refresh_agent_keys(cx);
                                                        }
                                                        Some(EditorDropdown::SshKey)
                                                    } else {
                                                        None
                                                    };
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_size(px(12.0))
                                                    .text_color(theme.text_primary)
                                                    .child(selected_ssh_key_display),
                                            )
                                            .child(
                                                div()
                                                    .flex_none()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(if ssh_key_dropdown_open {
                                                        "▴"
                                                    } else {
                                                        "▾"
                                                    }),
                                            ),
                                    )
                                    .when(ssh_key_dropdown_open, |wrap| {
                                        let auto_selected = self.edit_ssh_key_fp.is_none()
                                            && self.edit_vault_key_id.is_none();
                                        let mut list = div()
                                            .id("conn-edit-ssh-key-menu-list")
                                            .max_h(px(200.0))
                                            .overflow_y_scroll().restrict_scroll_to_axis()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .child(
                                                div()
                                                    .id("conn-ssh-key-opt-auto")
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if auto_selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .text_size(px(12.0))
                                                    .text_color(if auto_selected {
                                                        theme.text_primary
                                                    } else {
                                                        theme.text_secondary
                                                    })
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.edit_ssh_key_fp = None;
                                                            this.edit_ssh_key_label = None;
                                                            this.edit_vault_key_id = None;
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Auto (All SSH Agent Keys)")
                                                    .when(auto_selected, |r| {
                                                        r.child(
                                                            div()
                                                                .text_size(px(11.0))
                                                                .text_color(theme.accent)
                                                                .child("✓"),
                                                        )
                                                    }),
                                            );

                                        if pinned_key_missing
                                            && let Some(pinned_fp) = self.edit_ssh_key_fp.clone()
                                        {
                                            let missing_label = self
                                                .edit_ssh_key_label
                                                .clone()
                                                .unwrap_or_else(|| pinned_fp.clone());
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(theme.button_hover_bg)
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_col()
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(12.0))
                                                                    .text_color(theme.text_primary)
                                                                    .child(missing_label),
                                                            )
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(10.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child("Pinned key not currently offered by SSH Agent"),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_none()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.accent)
                                                            .child("✓"),
                                                    ),
                                            );
                                        }

                                        for (idx, vk) in vault_keys.iter().enumerate() {
                                            let selected = self.edit_vault_key_id == Some(vk.id);
                                            let vk_id = vk.id;
                                            let name_lbl = format!("Vault: {}", vk.name);
                                            let meta_line = format!(
                                                "{} · {} · Encrypted Vault",
                                                vk.algorithm,
                                                vk.short_fingerprint()
                                            );
                                            list = list.child(
                                                div()
                                                    .id(("conn-vault-key-opt", idx))
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.0))
                                                    .cursor_pointer()
                                                    .hover(|h| h.bg(theme.button_hover_bg))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_vault_key_id = Some(vk_id);
                                                            this.edit_ssh_key_fp = None;
                                                            this.edit_ssh_key_label = None;
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_col()
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(12.0))
                                                                    .text_color(theme.text_primary)
                                                                    .child(name_lbl),
                                                            )
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(10.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child(meta_line),
                                                            ),
                                                    )
                                                    .when(selected, |r| {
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

                                        for (idx, key) in self.agent_keys.iter().enumerate() {
                                            let selected = self.edit_ssh_key_fp.as_deref()
                                                == Some(key.fingerprint.as_str());
                                            let fp_clone = key.fingerprint.clone();
                                            let label_clone = key.display_label();
                                            let stored_label = format!(
                                                "{} ({})",
                                                key.display_label(),
                                                key.algorithm
                                            );
                                            let meta_line = format!(
                                                "{} · {} · {}",
                                                key.algorithm,
                                                key.short_fingerprint(),
                                                key.source
                                            );
                                            list = list.child(
                                                div()
                                                    .id(("conn-ssh-key-opt", idx))
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.0))
                                                    .cursor_pointer()
                                                    .hover(|h| h.bg(theme.button_hover_bg))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_vault_key_id = None;
                                                            this.edit_ssh_key_fp =
                                                                Some(fp_clone.clone());
                                                            this.edit_ssh_key_label =
                                                                Some(stored_label.clone());
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_col()
                                                            .gap(px(1.0))
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(12.0))
                                                                    .text_color(theme.text_primary)
                                                                    .child(label_clone),
                                                            )
                                                            .child(
                                                                div()
                                                                    .truncate()
                                                                    .text_size(px(10.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child(meta_line),
                                                            ),
                                                    )
                                                    .when(selected, |r| {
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

                                        if self.agent_keys_loading {
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child("Loading keys from 1Password / SSH Agent…"),
                                            );
                                        } else if self.agent_keys.is_empty() {
                                            let hint = self
                                                .agent_keys_error
                                                .clone()
                                                .unwrap_or_else(|| {
                                                    "No keys found — unlock 1Password SSH Agent or add keys with ssh-add."
                                                        .to_string()
                                                });
                                            list = list.child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(hint),
                                            );
                                        }

                                        let menu = div()
                                            .id("conn-edit-ssh-key-menu")
                                            .occlude()
                                            .absolute()
                                            .top(px(36.0))
                                            .left_0()
                                            .right_0()
                                            .p(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(theme.tab_active_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .shadow_lg()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .child(list)
                                            .child(
                                                div()
                                                    .id("conn-ssh-key-refresh")
                                                    .mt(px(2.0))
                                                    .pt(px(5.0))
                                                    .px(px(8.0))
                                                    .pb(px(4.0))
                                                    .border_t_1()
                                                    .border_color(theme.modal_border())
                                                    .rounded(px(4.0))
                                                    .text_size(px(11.5))
                                                    .text_color(theme.accent)
                                                    .cursor_pointer()
                                                    .hover(|h| h.bg(theme.button_hover_bg))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.refresh_agent_keys(cx);
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("↻ Refresh Keys from SSH Agent"),
                                            );

                                        wrap.child(deferred(menu).with_priority(10))
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Jump Host / Bastion"),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .child(
                                                div()
                                                    .id("conn-edit-jump-select")
                                                    .h(px(32.0))
                                                    .px(px(10.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.modal_input_bg())
                                                    .border_1()
                                                    .border_color(if jump_dropdown_open {
                                                        theme.accent
                                                    } else {
                                                        theme.modal_border()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .cursor_pointer()
                                                    .hover(|h| h.border_color(theme.accent))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.active_field = ActiveField::None;
                                                            this.open_dropdown = if this.open_dropdown
                                                                == Some(EditorDropdown::JumpHost)
                                                            {
                                                                None
                                                            } else {
                                                                Some(EditorDropdown::JumpHost)
                                                            };
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(12.0))
                                                            .text_color(theme.text_primary)
                                                            .child(selected_jump_label),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child(if jump_dropdown_open {
                                                                "▴"
                                                            } else {
                                                                "▾"
                                                            }),
                                                    ),
                                            )
                                            .when(jump_dropdown_open, |wrap| {
                                                let mut list = div()
                                                    .id("conn-edit-jump-menu-list")
                                                    .max_h(px(200.0))
                                                    .overflow_y_scroll().restrict_scroll_to_axis()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0));
                                                for (idx, (jid, label)) in
                                                    jump_candidates.iter().enumerate()
                                                {
                                                    let selected = *jid == self.edit_jump_host_id;
                                                    let jid_copy = *jid;
                                                    list = list.child(
                                                        div()
                                                            .id(("conn-jump-opt", idx))
                                                            .px(px(8.0))
                                                            .py(px(5.0))
                                                            .rounded(px(4.0))
                                                            .bg(if selected {
                                                                theme.button_hover_bg
                                                            } else {
                                                                gpui::transparent_black()
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap(px(6.0))
                                                            .text_size(px(12.0))
                                                            .text_color(if selected {
                                                                theme.text_primary
                                                            } else {
                                                                theme.text_secondary
                                                            })
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.edit_jump_host_id =
                                                                            jid_copy;
                                                                        this.open_dropdown = None;
                                                                        cx.notify();
                                                                        cx.stop_propagation();
                                                                    },
                                                                ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .min_w_0()
                                                                    .truncate()
                                                                    .child(label.clone()),
                                                            )
                                                            .when(selected, |r| {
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
                                                let mut menu = div()
                                                    .id("conn-edit-jump-menu")
                                                    .occlude()
                                                    .absolute()
                                                    .top(px(36.0))
                                                    .left_0()
                                                    .right_0()
                                                    .p(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(theme.tab_active_bg)
                                                    .border_1()
                                                    .border_color(theme.modal_border())
                                                    .shadow_lg()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(2.0))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        |_, _, cx| {
                                                            cx.stop_propagation();
                                                        },
                                                    )
                                                    .child(list);
                                                if jump_candidates.len() == 1 {
                                                    menu = menu.child(
                                                        div()
                                                            .mt(px(2.0))
                                                            .pt(px(5.0))
                                                            .px(px(8.0))
                                                            .pb(px(3.0))
                                                            .border_t_1()
                                                            .border_color(theme.modal_border())
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child("No other saved hosts yet — save a bastion host first to tunnel through it."),
                                                    );
                                                }
                                                wrap.child(deferred(menu).with_priority(10))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Color Tag"),
                                    )
                                    .child({
                                        let mut row = div()
                                            .h(px(32.0))
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(6.0));
                                        let none_active = self.edit_color.is_none();
                                        row = row.child(
                                            div()
                                                .id("conn-color-none")
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .bg(theme.modal_input_bg())
                                                .border_1()
                                                .border_color(if none_active {
                                                    theme.accent
                                                } else {
                                                    theme.modal_border()
                                                })
                                                .text_size(px(10.5))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.edit_color = None;
                                                        this.open_dropdown = None;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("None"),
                                        );
                                        for &(id, _lbl, hex) in HOST_COLOR_PRESETS {
                                            let active = self.edit_color.as_deref() == Some(id);
                                            row = row.child(
                                                div()
                                                    .id(SharedString::from(format!("conn-color-{id}")))
                                                    .w(px(20.0))
                                                    .h(px(20.0))
                                                    .rounded_full()
                                                    .bg(rgb(hex))
                                                    .border_2()
                                                    .border_color(if active {
                                                        theme.text_primary
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .cursor_pointer()
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_color = Some(id.to_string());
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    ),
                                            );
                                        }
                                        row
                                    }),
                            ),
                    )
                    .child({
                        let tags_active = self.active_field == ActiveField::EditTags;
                        let tag_weak = cx.entity().downgrade();
                        let tag_placeholder = if self.edit_tags.is_empty() {
                            "Type a tag and press Enter (e.g. prod)…"
                        } else {
                            "Add tag…"
                        };
                        let mut chips_row = div()
                            .id("conn-edit-tags-box")
                            .min_h(px(34.0))
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(if tags_active {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(5.0))
                            .cursor_text()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.active_field = ActiveField::EditTags;
                                    this.open_dropdown = None;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            );
                        for (idx, tag) in self.edit_tags.iter().enumerate() {
                            chips_row = chips_row.child(
                                div()
                                    .id(("conn-edit-tag-chip", idx))
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(theme.tab_active_bg)
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .child(tag.clone())
                                    .child(
                                        div()
                                            .id(("conn-edit-tag-remove", idx))
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| h.text_color(theme.text_primary))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    if idx < this.edit_tags.len() {
                                                        this.edit_tags.remove(idx);
                                                    }
                                                    this.active_field = ActiveField::EditTags;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("×"),
                                    ),
                            );
                        }
                        chips_row = chips_row.child(
                            div().flex_1().min_w(px(120.0)).child(render_text_field(
                                "conn-edit-tags-input",
                                &self.edit_tag_input,
                                tag_placeholder,
                                tags_active,
                                TextFieldStyle {
                                    font_family: self.ui_font_family.clone(),
                                    font_size: px(12.5),
                                    height: px(24.0),
                                    padding_x: px(2.0),
                                    radius: px(4.0),
                                    bg: gpui::transparent_black(),
                                    border: gpui::transparent_black(),
                                    focused_border: gpui::transparent_black(),
                                    text_color: theme.text_primary,
                                    placeholder_color: theme.text_muted,
                                    caret_color: theme.accent,
                                    selection_bg: theme.accent.opacity(0.32),
                                    masked: false,
                                },
                                move |window, cx| {
                                    if let Some(entity) = tag_weak.upgrade() {
                                        entity.update(cx, |this, cx| {
                                            this.active_field = ActiveField::EditTags;
                                            this.open_dropdown = None;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            )),
                        );
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Tags"),
                                    )
                                    .when(!self.edit_tags.is_empty(), |r| {
                                        r.child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!("{}/12", self.edit_tags.len())),
                                        )
                                    }),
                            )
                            .child(chips_row)
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .child("Password (optional — stored encrypted in vault)"),
                                    )
                                    .when(!self.edit_password.is_empty(), |r| {
                                        r.child(
                                            div()
                                                .id("conn-edit-password-clear")
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .cursor_pointer()
                                                .hover(|h| h.text_color(theme.text_primary))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.edit_password.zeroize();
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Clear"),
                                        )
                                    }),
                            )
                            .child(render_text_field(
                                "conn-edit-password",
                                &self.edit_password,
                                "Leave empty to use SSH agent or prompt on connect",
                                self.active_field == ActiveField::EditPassword,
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
                                    masked: true,
                                },
                                {
                                    let weak = cx.entity().downgrade();
                                    move |window, cx| {
                                        if let Some(entity) = weak.upgrade() {
                                            entity.update(cx, |this, cx| {
                                                this.active_field = ActiveField::EditPassword;
                                                this.open_dropdown = None;
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                            });
                                        }
                                    }
                                },
                            )),
                    )
                    .child(self.render_input_field(
                        "conn-edit-proxy",
                        "Proxy (HTTP CONNECT / SOCKS5)",
                        &self.edit_proxy,
                        "Optional: http://proxy:8080 or socks5://127.0.0.1:1080",
                        ActiveField::EditProxy,
                        cx,
                    ))
                    .child(self.render_input_field(
                        "conn-edit-env",
                        "Environment (SetEnv)",
                        &self.edit_env,
                        "Optional: EDITOR=vim, LC_ALL=en_US.UTF-8",
                        ActiveField::EditEnv,
                        cx,
                    ))
                    .child(self.render_input_field(
                        "conn-edit-port-forwards",
                        "Port Forwards (Auto-Start on Connect)",
                        &self.edit_port_forwards,
                        "Optional: L 5432:127.0.0.1:5432, R 8080:127.0.0.1:3000, D 1080",
                        ActiveField::EditPortForwards,
                        cx,
                    ))
                    .child(self.render_input_field(
                        "conn-edit-startup-cmd",
                        "Startup Command (Remote Exec with PTY)",
                        &self.edit_startup_command,
                        "Optional: tmux attach -d || tmux new",
                        ActiveField::EditStartupCommand,
                        cx,
                    ))
                    .child({
                        let tunnel_only = self.edit_tunnel_only;
                        div()
                            .id("conn-edit-tunnel-only")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .cursor_pointer()
                            .hover(|h| h.border_color(theme.accent))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.edit_tunnel_only = !this.edit_tunnel_only;
                                    this.open_dropdown = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(theme.text_primary)
                                            .child("Tunnel Only (-N, No Remote Shell)"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Keep the SSH transport alive for saved port forwards without opening a shell"),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if tunnel_only {
                                        theme.accent
                                    } else {
                                        theme.tab_hover_bg
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if tunnel_only {
                                        theme.accent_fg
                                    } else {
                                        theme.text_secondary
                                    })
                                    .child(if tunnel_only { "On" } else { "Off" }),
                            )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_secondary)
                                    .child("Terminal Color Scheme Override"),
                            )
                            .child(
                                div()
                                    .relative()
                                    .w_full()
                                    .child(
                                        div()
                                            .id("conn-edit-scheme-trigger")
                                            .h(px(32.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(theme.modal_input_bg())
                                            .border_1()
                                            .border_color(if scheme_dropdown_open {
                                                theme.accent
                                            } else {
                                                theme.modal_border()
                                            })
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .cursor_pointer()
                                            .hover(|h| h.border_color(theme.accent))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.open_dropdown =
                                                        if this.open_dropdown
                                                            == Some(EditorDropdown::ColorScheme)
                                                        {
                                                            None
                                                        } else {
                                                            Some(EditorDropdown::ColorScheme)
                                                        };
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.0))
                                                    .text_color(theme.text_primary)
                                                    .child(selected_scheme_label.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(theme.text_muted)
                                                    .child("▾"),
                                            ),
                                    )
                                    .when(scheme_dropdown_open, |wrap| {
                                        let mut list = div()
                                            .id("conn-scheme-opt-scroll")
                                            .max_h(px(180.0))
                                            .overflow_y_scroll()
                                            .restrict_scroll_to_axis()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0));
                                        let scheme_options: Vec<(Option<String>, String)> =
                                            std::iter::once((
                                                None,
                                                "Default (Follow App)".to_string(),
                                            ))
                                            .chain(
                                                self.available_schemes
                                                    .iter()
                                                    .map(|s| (Some(s.clone()), s.clone())),
                                            )
                                            .collect();
                                        for (idx, (val, label)) in
                                            scheme_options.iter().enumerate()
                                        {
                                            let selected = *val == self.edit_color_scheme;
                                            let val_copy = val.clone();
                                            list = list.child(
                                                div()
                                                    .id(("conn-scheme-opt", idx))
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(if selected {
                                                        theme.button_hover_bg
                                                    } else {
                                                        gpui::transparent_black()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .text_size(px(12.0))
                                                    .text_color(if selected {
                                                        theme.text_primary
                                                    } else {
                                                        theme.text_secondary
                                                    })
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.edit_color_scheme =
                                                                val_copy.clone();
                                                            this.open_dropdown = None;
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child(label.clone())
                                                    .when(selected, |r| {
                                                        r.child(
                                                            div()
                                                                .text_size(px(11.0))
                                                                .text_color(theme.accent)
                                                                .child("✓"),
                                                        )
                                                    }),
                                            );
                                        }
                                        let menu = div()
                                            .id("conn-edit-scheme-menu")
                                            .occlude()
                                            .absolute()
                                            .top(px(36.0))
                                            .left_0()
                                            .right_0()
                                            .p(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(theme.tab_active_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .shadow_lg()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .child(list);
                                        wrap.child(deferred(menu).with_priority(10))
                                    }),
                            ),
                    )
                    .child({
                        let auto_log = self.edit_auto_log;
                        div()
                            .id("conn-edit-auto-log")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .cursor_pointer()
                            .hover(|h| h.border_color(theme.accent))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.edit_auto_log = !this.edit_auto_log;
                                    this.open_dropdown = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(theme.text_primary)
                                            .child("Auto-Log Session to Disk"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Automatically save terminal output to a private local log file on connect"),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if auto_log {
                                        theme.accent
                                    } else {
                                        theme.tab_hover_bg
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if auto_log {
                                        theme.accent_fg
                                    } else {
                                        theme.text_secondary
                                    })
                                    .child(if auto_log { "On" } else { "Off" }),
                            )
                    })
                    .child(self.render_input_field(
                        "conn-edit-notes",
                        "Notes",
                        &self.edit_notes,
                        "Optional description or reminder",
                        ActiveField::EditNotes,
                        cx,
                    ))
                    .child({
                        let fwd_agent = self.edit_forward_agent;
                        div()
                            .id("conn-edit-forward-agent")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_input_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .cursor_pointer()
                            .hover(|h| h.border_color(theme.accent))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.edit_forward_agent = !this.edit_forward_agent;
                                    this.open_dropdown = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(theme.text_primary)
                                            .child("Forward SSH Agent (ForwardAgent)"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Opt-in per host: allow remote git/ssh to request signatures from your local agent"),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if fwd_agent {
                                        theme.accent
                                    } else {
                                        theme.tab_hover_bg
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if fwd_agent {
                                        theme.accent_fg
                                    } else {
                                        theme.text_secondary
                                    })
                                    .child(if fwd_agent { "On" } else { "Off" }),
                            )
                    })
                    .when_some(self.error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    }),
                ),
            )
            .child(
                div()
                    .px(px(28.0))
                    .py(px(12.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_t_1()
                    .border_color(theme.modal_border())
                    .child(
                        div()
                            .w_full()
                            .max_w(px(760.0))
                            .flex()
                            .items_center()
                            .justify_end()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("conn-editor-cancel")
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
                                            this.edit_password.zeroize();
                                            this.edit_proxy.zeroize();
                                            this.edit_env.zeroize();
                                            this.edit_port_forwards.zeroize();
                                            this.edit_startup_command.zeroize();
                                            this.view = ManagerView::List;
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
                                    .id("conn-editor-save")
                                    .px(px(14.0))
                                    .h(px(30.0))
                                    .rounded(px(6.0))
                                    .bg(theme.tab_hover_bg)
                                    .border_1()
                                    .border_color(theme.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.save_editor(false, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Save"),
                            )
                            .child(
                                div()
                                    .id("conn-editor-save-connect")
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
                                            this.save_editor(true, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Save & Connect"),
                            ),
                        ),
                    ),
            )
            .into_any_element()
    }

}
