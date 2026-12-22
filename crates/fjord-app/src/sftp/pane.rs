//! Dual-pane Remote & Local file list rendering, home-anchored breadcrumbs, and sortable column headers.

use super::*;

impl SftpBrowserView {
    pub(super) fn render_pane(
        &self,
        side: PaneSide,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let is_focused = self.focused_pane == side;
        let is_remote = side == PaneSide::Remote;
        let weak_for_path = cx.entity().downgrade();

        let (sort_col, sort_asc, path_editing, sel_count) = if is_remote {
            (
                self.remote_sort_col,
                self.remote_sort_asc,
                self.remote_path_editing,
                self.remote_selected.len(),
            )
        } else {
            (
                self.local_sort_col,
                self.local_sort_asc,
                self.local_path_editing,
                self.local_selected.len(),
            )
        };

        let side_id = if is_remote { "remote" } else { "local" };

        let sort_header =
            |id_suffix: &'static str, label: &'static str, col: SortColumn, right_align: bool| {
                let active = sort_col == col;
                let arrow = if active {
                    if sort_asc { " ▴" } else { " ▾" }
                } else {
                    ""
                };
                let mut el = div()
                    .id(SharedString::from(format!("sftp-sort-{side_id}-{id_suffix}")))
                    .size_full()
                    .flex()
                    .items_center()
                    .rounded(px(3.0))
                    .cursor_pointer()
                    .text_size(px(11.0))
                    .text_color(if active {
                        theme.text_primary
                    } else {
                        theme.text_muted
                    })
                    .hover(|h| {
                        h.bg(theme.tab_hover_bg.opacity(0.65))
                            .text_color(theme.text_primary)
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            let default_asc = matches!(col, SortColumn::Name | SortColumn::Kind);
                            if is_remote {
                                if this.remote_sort_col == col {
                                    this.remote_sort_asc = !this.remote_sort_asc;
                                } else {
                                    this.remote_sort_col = col;
                                    this.remote_sort_asc = default_asc;
                                }
                                this.remote_view_dirty = true;
                            } else {
                                if this.local_sort_col == col {
                                    this.local_sort_asc = !this.local_sort_asc;
                                } else {
                                    this.local_sort_col = col;
                                    this.local_sort_asc = default_asc;
                                }
                                this.local_view_dirty = true;
                            }
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    );
                el = if right_align {
                    el.justify_end()
                } else {
                    el.justify_start()
                };
                el.child(format!("{label}{arrow}"))
            };

        let icon_btn = |id_suffix: &'static str, label: &'static str| {
            div()
                .id(SharedString::from(format!("sftp-{side_id}-{id_suffix}")))
                .px(px(6.0))
                .h(px(24.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .text_size(px(11.0))
                .text_color(theme.text_secondary)
                .cursor_pointer()
                .hover(|h| {
                    h.bg(theme.button_hover_bg)
                        .text_color(theme.text_primary)
                })
                .child(label)
        };

        let path_widget: AnyElement = if path_editing {
            let field = if is_remote {
                &self.remote_path_buf
            } else {
                &self.local_path_buf
            };
            let active = if is_remote {
                self.active_field == ActiveTextField::RemotePath
            } else {
                self.active_field == ActiveTextField::LocalPath
            };
            div()
                .id(SharedString::from(format!("sftp-{side_id}-path-input-wrap")))
                .flex_1()
                .min_w_0()
                .on_mouse_down_out(cx.listener(move |this, _, _, cx| {
                    if is_remote {
                        if this.remote_path_editing {
                            this.remote_path_editing = false;
                            if this.active_field == ActiveTextField::RemotePath {
                                this.active_field = ActiveTextField::None;
                            }
                            cx.notify();
                        }
                    } else if this.local_path_editing {
                        this.local_path_editing = false;
                        if this.active_field == ActiveTextField::LocalPath {
                            this.active_field = ActiveTextField::None;
                        }
                        cx.notify();
                    }
                }))
                .child(render_text_field(
                    if is_remote {
                        "sftp-remote-path-input"
                    } else {
                        "sftp-local-path-input"
                    },
                    field,
                    if is_remote {
                        "/path/on/server"
                    } else {
                        "~/folder"
                    },
                    active,
                    TextFieldStyle {
                        font_family: self.mono_font_family.clone(),
                        font_size: px(11.5),
                        height: px(24.0),
                        padding_x: px(7.0),
                        radius: px(5.0),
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
                        if let Some(entity) = weak_for_path.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.focused_pane = side;
                                this.active_field = if is_remote {
                                    ActiveTextField::RemotePath
                                } else {
                                    ActiveTextField::LocalPath
                                };
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                            });
                        }
                    },
                ))
                .into_any_element()
        } else {
            // Clickable breadcrumb bar (e.g. `forge › ifg-general-worker › storage ⌄`) with
            // single-click jump to any parent/home folder and dropdown for full hierarchy.
            enum CrumbTarget {
                Remote(String),
                Local(PathBuf),
            }
            let crumbs: Vec<(String, CrumbTarget)> = if is_remote {
                let (vis, _) =
                    build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
                vis.into_iter()
                    .map(|(label, target)| (sanitize_terminal_text(&label), CrumbTarget::Remote(target)))
                    .collect()
            } else {
                let (vis, _) =
                    build_local_breadcrumbs(&self.local_path, self.local_home.as_deref());
                vis.into_iter()
                    .map(|(label, target)| (sanitize_terminal_text(&label), CrumbTarget::Local(target)))
                    .collect()
            };

            let total_crumbs = crumbs.len();
            // Keep deep paths compact: show root/home + `…` + last 3 segments.
            let (display_indices, has_ellipsis): (Vec<usize>, bool) = if total_crumbs > 4 {
                (
                    vec![0, total_crumbs - 3, total_crumbs - 2, total_crumbs - 1],
                    true,
                )
            } else {
                ((0..total_crumbs).collect(), false)
            };

            let mut bar = div()
                .id(SharedString::from(format!("sftp-{side_id}-path-bar")))
                .flex_1()
                .min_w_0()
                .h(px(24.0))
                .px(px(3.0))
                .flex()
                .items_center()
                .gap(px(1.0))
                .overflow_hidden();

            for (pos_idx, &crumb_idx) in display_indices.iter().enumerate() {
                if pos_idx > 0 {
                    bar = bar.child(
                        div()
                            .flex_none()
                            .px(px(2.0))
                            .text_size(px(12.0))
                            .text_color(theme.text_muted.opacity(0.75))
                            .child("›"),
                    );
                }
                if has_ellipsis && pos_idx == 1 {
                    bar = bar
                        .child(
                            div()
                                .id(SharedString::from(format!("sftp-{side_id}-crumb-ellipsis")))
                                .flex_none()
                                .px(px(4.0))
                                .h(px(20.0))
                                .rounded(px(4.0))
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.bg(theme.tab_hover_bg).text_color(theme.text_primary)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                        this.focused_pane = side;
                                        this.context_menu = None;
                                        this.focus_handle.focus(window, cx);
                                        this.open_path_menu(side, ev.position, window, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("…"),
                        )
                        .child(
                            div()
                                .flex_none()
                                .px(px(2.0))
                                .text_size(px(12.0))
                                .text_color(theme.text_muted.opacity(0.75))
                                .child("›"),
                        );
                }

                let is_last = crumb_idx + 1 == total_crumbs;
                let (label, target) = &crumbs[crumb_idx];
                let label_text = label.clone();

                if is_last {
                    bar = bar.child(
                        div()
                            .id(SharedString::from(format!(
                                "sftp-{side_id}-crumb-active"
                            )))
                            .min_w_0()
                            .px(px(5.0))
                            .h(px(21.0))
                            .rounded(px(4.0))
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.tab_hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                    this.focused_pane = side;
                                    this.context_menu = None;
                                    this.focus_handle.focus(window, cx);
                                    this.open_path_menu(side, ev.position, window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.accent)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label_text),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(10.5))
                                    .text_color(theme.accent)
                                    .child("⌄"),
                            ),
                    );
                } else {
                    let remote_target = match target {
                        CrumbTarget::Remote(p) => Some(p.clone()),
                        CrumbTarget::Local(_) => None,
                    };
                    let local_target = match target {
                        CrumbTarget::Local(p) => Some(p.clone()),
                        CrumbTarget::Remote(_) => None,
                    };
                    bar = bar.child(
                        div()
                            .id(SharedString::from(format!(
                                "sftp-{side_id}-crumb-{crumb_idx}"
                            )))
                            .flex_none()
                            .max_w(px(140.0))
                            .px(px(5.0))
                            .h(px(21.0))
                            .rounded(px(4.0))
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.tab_hover_bg).text_color(theme.text_primary))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.focused_pane = side;
                                    this.context_menu = None;
                                    this.path_menu = None;
                                    this.active_field = ActiveTextField::None;
                                    if let Some(p) = &remote_target {
                                        this.navigate_remote(p.clone(), cx);
                                    } else if let Some(p) = &local_target {
                                        this.navigate_local(p.clone(), cx);
                                    }
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label_text),
                            ),
                    );
                }
            }

            // Clicking the empty space to the right of the breadcrumbs switches to free-text edit.
            bar.child(
                div()
                    .id(SharedString::from(format!("sftp-{side_id}-path-edit-area")))
                    .flex_1()
                    .min_w(px(14.0))
                    .h_full()
                    .cursor_text()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.focused_pane = side;
                            this.path_menu = None;
                            if is_remote {
                                let initial = if (this.remote_path.is_empty() || this.remote_path == ".")
                                    && let Some(home) = this.remote_home.as_ref()
                                {
                                    home.clone()
                                } else {
                                    this.remote_path.clone()
                                };
                                this.remote_path_buf.set_text(initial);
                                this.remote_path_buf.select_all();
                                this.remote_path_editing = true;
                                this.local_path_editing = false;
                                this.active_field = ActiveTextField::RemotePath;
                            } else {
                                this.local_path_buf
                                    .set_text(this.local_path.display().to_string());
                                this.local_path_buf.select_all();
                                this.local_path_editing = true;
                                this.remote_path_editing = false;
                                this.active_field = ActiveTextField::LocalPath;
                            }
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
            )
            .into_any_element()
        };

        let list_body: AnyElement = if is_remote {
            if self.remote_loading && self.remote_entries.is_empty() {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("Connecting & listing remote directory…")
                    .into_any_element()
            } else if let Some(err) = self.remote_error.clone() {
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.0))
                    .px(px(20.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(rgb(0xe06c75))
                            .child(err),
                    )
                    .child(
                        div()
                            .id("sftp-remote-retry")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.reconnect_remote(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Reconnect"),
                    )
                    .into_any_element()
            } else {
                let items_rc = Arc::clone(&self.cached_remote_view);
                let count = items_rc.len();
                if count == 0 {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child(if self.filter_buf.is_empty() {
                            "Empty directory"
                        } else {
                            "No matching files"
                        })
                        .into_any_element()
                } else {
                    let row_theme = theme.clone();
                    let mono_font = self.mono_font_family.clone();
                    let list_items = Arc::clone(&items_rc);
                    let mut list = uniform_list(
                        "sftp-remote-list",
                        count,
                        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                            let pane_focused = this.focused_pane == PaneSide::Remote;
                            let is_dark = row_theme.is_ui_dark();
                            let file_fg: Hsla = if is_dark {
                                row_theme.text_primary
                            } else {
                                rgb(0x111827).into()
                            };
                            let meta_fg: Hsla = if is_dark {
                                rgb(0x7c8597).into()
                            } else {
                                rgb(0x8a919e).into()
                            };
                            let unfocused_sel_bg: Hsla = if is_dark {
                                rgba(0xffffff1a).into()
                            } else {
                                rgb(0xe5e7eb).into()
                            };
                            let show_size = this.prefs.show_size;
                            let show_date = this.prefs.show_date;
                            let show_kind = this.prefs.show_kind;
                            let show_perms = this.prefs.show_permissions;
                            let date_w = if this.prefs.date_format == "iso" {
                                px(118.0)
                            } else {
                                px(144.0)
                            };
                            range
                                .map(|idx| {
                                    let row_data = &list_items[idx];
                                    let entry = &row_data.entry;
                                    let selected = this.remote_selected.contains(&entry.name);
                                    let active_sel = selected && pane_focused;
                                    let name_color = if active_sel {
                                        row_theme.accent_fg
                                    } else {
                                        file_fg
                                    };
                                    let col_meta_color = if active_sel {
                                        row_theme.accent_fg.opacity(0.86)
                                    } else {
                                        meta_fg
                                    };
                                    div()
                                        .id(("sftp-r-row", idx))
                                        .h(px(22.0))
                                        .w_full()
                                        .px(px(6.0))
                                        .flex()
                                        .items_center()
                                        .cursor_default()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(
                                                move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                    let Some(clicked) =
                                                        this.cached_remote_view.get(idx).cloned()
                                                    else {
                                                        return;
                                                    };
                                                    let entry_name = clicked.entry.name.clone();
                                                    let entry_is_dir = clicked.entry.is_dir;
                                                    this.focus_handle.focus(window, cx);
                                                    this.focused_pane = PaneSide::Remote;
                                                    this.log_focused = false;
                                                    this.active_field = ActiveTextField::None;
                                                    this.context_menu = None;
                                                    let multi = ev.modifiers.platform
                                                        || ev.modifiers.control;
                                                    if ev.click_count >= 2 {
                                                        if entry_is_dir {
                                                            let next = join_remote_path(
                                                                &this.remote_path,
                                                                &entry_name,
                                                            );
                                                            this.navigate_remote(next, cx);
                                                        } else {
                                                            this.enqueue_remote_entries_for_download(
                                                                vec![clicked.entry],
                                                                cx,
                                                            );
                                                        }
                                                    } else if ev.modifiers.shift
                                                        && let Some(anchor) = &this.remote_anchor
                                                        && let Some(a_idx) = this
                                                            .cached_remote_view
                                                            .iter()
                                                            .position(|r| &r.entry.name == anchor)
                                                    {
                                                        let (lo, hi) = if a_idx <= idx {
                                                            (a_idx, idx)
                                                        } else {
                                                            (idx, a_idx)
                                                        };
                                                        this.remote_selected.clear();
                                                        for r in &this.cached_remote_view[lo..=hi] {
                                                            this.remote_selected
                                                                .insert(r.entry.name.clone());
                                                        }
                                                    } else if multi {
                                                        if !this
                                                            .remote_selected
                                                            .remove(&entry_name)
                                                        {
                                                            this.remote_selected
                                                                .insert(entry_name.clone());
                                                        }
                                                        this.remote_anchor = Some(entry_name);
                                                    } else {
                                                        this.remote_selected.clear();
                                                        this.remote_selected
                                                            .insert(entry_name.clone());
                                                        this.remote_anchor = Some(entry_name);
                                                    }
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                },
                                            ),
                                        )
                                        .on_mouse_down(
                                            MouseButton::Right,
                                            cx.listener(
                                                move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                    let Some(clicked) =
                                                        this.cached_remote_view.get(idx)
                                                    else {
                                                        return;
                                                    };
                                                    let name_for_ctx = clicked.entry.name.clone();
                                                    let entry_is_dir = clicked.entry.is_dir;
                                                    this.focus_handle.focus(window, cx);
                                                    this.focused_pane = PaneSide::Remote;
                                                    this.log_focused = false;
                                                    this.active_field = ActiveTextField::None;
                                                    if !this.remote_selected.contains(&name_for_ctx)
                                                    {
                                                        this.remote_selected.clear();
                                                        this.remote_selected
                                                            .insert(name_for_ctx.clone());
                                                        this.remote_anchor =
                                                            Some(name_for_ctx.clone());
                                                    }
                                                    this.open_context_menu(
                                                        PaneSide::Remote,
                                                        Some(name_for_ctx),
                                                        entry_is_dir,
                                                        ev.position,
                                                        window,
                                                        cx,
                                                    );
                                                    cx.stop_propagation();
                                                },
                                            ),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .h(px(21.0))
                                                .px(px(6.0))
                                                .rounded(px(5.0))
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .bg(if active_sel {
                                                    row_theme.accent
                                                } else if selected {
                                                    unfocused_sel_bg
                                                } else {
                                                    Hsla::from(rgba(0x00000000))
                                                })
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .overflow_hidden()
                                                        .child(render_entry_icon_kind(
                                                            row_data.icon_kind,
                                                            entry.is_dir,
                                                            entry.is_symlink,
                                                            is_dark,
                                                            active_sel,
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(12.5))
                                                                .text_color(name_color)
                                                                .overflow_hidden()
                                                                .whitespace_nowrap()
                                                                .text_ellipsis()
                                                                .child(row_data.display_name.clone()),
                                                        ),
                                                )
                                                .when(show_size, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(74.0))
                                                            .flex()
                                                            .justify_end()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(row_data.formatted_size.clone()),
                                                    )
                                                })
                                                .when(show_date, |row| {
                                                    row.child(
                                                        div()
                                                            .w(date_w)
                                                            .pl(px(8.0))
                                                            .flex()
                                                            .justify_start()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(row_data.formatted_mtime.clone()),
                                                    )
                                                })
                                                .when(show_kind, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(106.0))
                                                            .flex()
                                                            .justify_start()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_ellipsis()
                                                            .child(row_data.kind_label),
                                                    )
                                                })
                                                .when(show_perms, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(72.0))
                                                            .flex()
                                                            .justify_start()
                                                            .font_family(mono_font.clone())
                                                            .text_size(px(10.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(row_data.formatted_perms.clone()),
                                                    )
                                                }),
                                        )
                                        .into_any_element()
                                })
                                .collect::<Vec<_>>()
                        }),
                    )
                    .track_scroll(&self.remote_scroll)
                    .py(px(6.0))
                    .size_full();
                    list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                    list.into_any_element()
                }
            }
        } else if let Some(err) = self.local_error.clone() {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .px(px(20.0))
                .text_size(px(12.0))
                .text_color(rgb(0xe06c75))
                .child(err)
                .into_any_element()
        } else {
            let items_rc = Arc::clone(&self.cached_local_view);
            let count = items_rc.len();
            if count == 0 {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child(if self.filter_buf.is_empty() {
                        "Empty folder"
                    } else {
                        "No matching files"
                    })
                    .into_any_element()
            } else {
                let row_theme = theme.clone();
                let mono_font = self.mono_font_family.clone();
                let list_items = Arc::clone(&items_rc);
                let mut list = uniform_list(
                    "sftp-local-list",
                    count,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                        let pane_focused = this.focused_pane == PaneSide::Local;
                        let is_dark = row_theme.is_ui_dark();
                        let file_fg: Hsla = if is_dark {
                            row_theme.text_primary
                        } else {
                            rgb(0x111827).into()
                        };
                        let meta_fg: Hsla = if is_dark {
                            rgb(0x7c8597).into()
                        } else {
                            rgb(0x8a919e).into()
                        };
                        let unfocused_sel_bg: Hsla = if is_dark {
                            rgba(0xffffff1a).into()
                        } else {
                            rgb(0xe5e7eb).into()
                        };
                        let show_size = this.prefs.show_size;
                        let show_date = this.prefs.show_date;
                        let show_kind = this.prefs.show_kind;
                        let show_perms = this.prefs.show_permissions;
                        let date_w = if this.prefs.date_format == "iso" {
                            px(118.0)
                        } else {
                            px(144.0)
                        };
                        range
                            .map(|idx| {
                                let row_data = &list_items[idx];
                                let entry = &row_data.entry;
                                let selected = this.local_selected.contains(&entry.name);
                                let active_sel = selected && pane_focused;
                                let name_color = if active_sel {
                                    row_theme.accent_fg
                                } else {
                                    file_fg
                                };
                                let col_meta_color = if active_sel {
                                    row_theme.accent_fg.opacity(0.86)
                                } else {
                                    meta_fg
                                };
                                div()
                                    .id(("sftp-l-row", idx))
                                    .h(px(22.0))
                                    .w_full()
                                    .px(px(6.0))
                                    .flex()
                                    .items_center()
                                    .cursor_default()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                let Some(clicked) =
                                                    this.cached_local_view.get(idx).cloned()
                                                else {
                                                    return;
                                                };
                                                let entry_name = clicked.entry.name.clone();
                                                let entry_is_dir = clicked.entry.is_dir;
                                                let entry_path = clicked.entry.path;
                                                this.focus_handle.focus(window, cx);
                                                this.focused_pane = PaneSide::Local;
                                                this.log_focused = false;
                                                this.active_field = ActiveTextField::None;
                                                this.context_menu = None;
                                                let multi = ev.modifiers.platform
                                                    || ev.modifiers.control;
                                                if ev.click_count >= 2 {
                                                    if entry_is_dir {
                                                        this.navigate_local(entry_path, cx);
                                                    } else {
                                                        this.enqueue_local_paths_for_upload(
                                                            vec![entry_path],
                                                            cx,
                                                        );
                                                    }
                                                } else if ev.modifiers.shift
                                                    && let Some(anchor) = &this.local_anchor
                                                    && let Some(a_idx) = this
                                                        .cached_local_view
                                                        .iter()
                                                        .position(|r| &r.entry.name == anchor)
                                                {
                                                    let (lo, hi) = if a_idx <= idx {
                                                        (a_idx, idx)
                                                    } else {
                                                        (idx, a_idx)
                                                    };
                                                    this.local_selected.clear();
                                                    for r in &this.cached_local_view[lo..=hi] {
                                                        this.local_selected
                                                            .insert(r.entry.name.clone());
                                                    }
                                                } else if multi {
                                                    if !this.local_selected.remove(&entry_name) {
                                                        this.local_selected
                                                            .insert(entry_name.clone());
                                                    }
                                                    this.local_anchor = Some(entry_name);
                                                } else {
                                                    this.local_selected.clear();
                                                    this.local_selected
                                                        .insert(entry_name.clone());
                                                    this.local_anchor = Some(entry_name);
                                                }
                                                cx.notify();
                                                cx.stop_propagation();
                                            },
                                        ),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(
                                            move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                let Some(clicked) =
                                                    this.cached_local_view.get(idx)
                                                else {
                                                    return;
                                                };
                                                let name_for_ctx = clicked.entry.name.clone();
                                                let entry_is_dir = clicked.entry.is_dir;
                                                this.focus_handle.focus(window, cx);
                                                this.focused_pane = PaneSide::Local;
                                                this.log_focused = false;
                                                this.active_field = ActiveTextField::None;
                                                if !this.local_selected.contains(&name_for_ctx) {
                                                    this.local_selected.clear();
                                                    this.local_selected
                                                        .insert(name_for_ctx.clone());
                                                    this.local_anchor = Some(name_for_ctx.clone());
                                                }
                                                this.open_context_menu(
                                                    PaneSide::Local,
                                                    Some(name_for_ctx),
                                                    entry_is_dir,
                                                    ev.position,
                                                    window,
                                                    cx,
                                                );
                                                cx.stop_propagation();
                                            },
                                        ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .h(px(21.0))
                                            .px(px(6.0))
                                            .rounded(px(5.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .bg(if active_sel {
                                                row_theme.accent
                                            } else if selected {
                                                unfocused_sel_bg
                                            } else {
                                                Hsla::from(rgba(0x00000000))
                                            })
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .overflow_hidden()
                                                    .child(render_entry_icon_kind(
                                                        row_data.icon_kind,
                                                        entry.is_dir,
                                                        entry.is_symlink,
                                                        is_dark,
                                                        active_sel,
                                                    ))
                                                    .child(
                                                        div()
                                                            .text_size(px(12.5))
                                                            .text_color(name_color)
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_ellipsis()
                                                            .child(row_data.display_name.clone()),
                                                    ),
                                            )
                                            .when(show_size, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(74.0))
                                                        .flex()
                                                        .justify_end()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(row_data.formatted_size.clone()),
                                                )
                                            })
                                            .when(show_date, |row| {
                                                row.child(
                                                    div()
                                                        .w(date_w)
                                                        .pl(px(8.0))
                                                        .flex()
                                                        .justify_start()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(row_data.formatted_mtime.clone()),
                                                )
                                            })
                                            .when(show_kind, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(106.0))
                                                        .flex()
                                                        .justify_start()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_ellipsis()
                                                        .child(row_data.kind_label),
                                                )
                                            })
                                            .when(show_perms, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(72.0))
                                                        .flex()
                                                        .justify_start()
                                                        .font_family(mono_font.clone())
                                                        .text_size(px(10.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(row_data.formatted_perms.clone()),
                                                )
                                            }),
                                    )
                                    .into_any_element()
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.local_scroll)
                .py(px(6.0))
                .size_full();
                list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                list.into_any_element()
            }
        };

        let mut pane = div()
            .id(SharedString::from(format!("sftp-pane-{side_id}")))
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(theme.modal_bg())
            .border_1()
            .border_color(if is_focused {
                theme.accent.opacity(0.65)
            } else {
                theme.modal_border()
            })
            .rounded(px(8.0))
            .overflow_hidden()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.open_context_menu(side, None, false, ev.position, window, cx);
                    cx.stop_propagation();
                }),
            );

        // Allow dropping files/folders from Finder/Explorer onto the Remote pane to upload them.
        if is_remote {
            pane = pane.on_drop(cx.listener(|this, dropped: &ExternalPaths, _, cx| {
                let paths = dropped.paths().to_vec();
                this.enqueue_local_paths_for_upload(paths, cx);
            }));
        }

        pane.child(
            // Pane header bar: badge + path + action buttons
            div()
                .flex_none()
                .h(px(36.0))
                .px(px(10.0))
                .rounded_t(px(7.0))
                .bg(theme.chrome_bg)
                .border_b_1()
                .border_color(theme.chrome_border)
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_none()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(if is_remote {
                            theme.accent.opacity(0.16)
                        } else {
                            theme.tab_hover_bg
                        })
                        .text_size(px(10.0))
                        .text_color(if is_remote {
                            theme.accent
                        } else {
                            theme.text_secondary
                        })
                        .child(if is_remote { "REMOTE" } else { "LOCAL" }),
                )
                .child(path_widget)
                .when(sel_count > 0, |bar| {
                    bar.child(
                        div()
                            .id(SharedString::from(format!("sftp-{side_id}-transfer-btn")))
                            .px(px(8.0))
                            .h(px(24.0))
                            .rounded(px(5.0))
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .text_size(px(11.0))
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    if is_remote {
                                        let chosen: Vec<SftpEntry> = this
                                            .filtered_remote_entries()
                                            .into_iter()
                                            .filter(|e| this.remote_selected.contains(&e.name))
                                            .collect();
                                        this.enqueue_remote_entries_for_download(chosen, cx);
                                    } else {
                                        let chosen: Vec<PathBuf> = this
                                            .filtered_local_entries()
                                            .into_iter()
                                            .filter(|e| this.local_selected.contains(&e.name))
                                            .map(|e| e.path)
                                            .collect();
                                        this.enqueue_local_paths_for_upload(chosen, cx);
                                    }
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if is_remote {
                                format!("↓ Download ({sel_count})")
                            } else {
                                format!("↑ Upload ({sel_count})")
                            }),
                    )
                })
                .child(icon_btn("up", "↑").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let parent = parent_remote_path(&this.remote_path);
                            if parent != this.remote_path {
                                this.navigate_remote(parent, cx);
                            }
                        } else if let Some(parent) = this.local_path.parent() {
                            this.navigate_local(parent.to_path_buf(), cx);
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("home", "~").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let home = this
                                .remote_home
                                .clone()
                                .unwrap_or_else(|| ".".to_string());
                            this.navigate_remote(home, cx);
                        } else if let Some(home) = dirs::home_dir() {
                            this.navigate_local(home, cx);
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("mkdir", "+ Folder").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.focused_pane = side;
                        this.dialog = Some(ModalDialog::NewFolder {
                            side,
                            input: TextFieldState::new(),
                        });
                        this.dialog_error = None;
                        this.active_field = ActiveTextField::DialogInput;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("refresh", "↻").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let p = this.remote_path.clone();
                            this.navigate_remote(p, cx);
                        } else {
                            this.refresh_local();
                            cx.notify();
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("cols", "⊞").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                        this.focused_pane = side;
                        this.log_focused = false;
                        this.focus_handle.focus(window, cx);
                        this.open_column_menu(ev.position, window, cx);
                        cx.stop_propagation();
                    }),
                )),
        )
        .child({
            let show_size = self.prefs.show_size;
            let show_date = self.prefs.show_date;
            let show_kind = self.prefs.show_kind;
            let show_perms = self.prefs.show_permissions;
            let date_w = if self.prefs.date_format == "iso" {
                px(118.0)
            } else {
                px(144.0)
            };
            // Sortable column header row (right-click anywhere on the header or click the grid icon to customize columns)
            div()
                .id(SharedString::from(format!("sftp-{side_id}-col-header")))
                .flex_none()
                .h(px(26.0))
                .px(px(12.0))
                .bg(theme.modal_sidebar_bg())
                .border_b_1()
                .border_color(theme.chrome_border)
                .flex()
                .items_center()
                .gap(px(8.0))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                        this.focused_pane = side;
                        this.log_focused = false;
                        this.focus_handle.focus(window, cx);
                        this.open_column_menu(ev.position, window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .child(sort_header("name", "Name", SortColumn::Name, false).pl(px(22.0))),
                )
                .when(show_size, |row| {
                    row.child(
                        div()
                            .w(px(74.0))
                            .h_full()
                            .child(sort_header("size", "Size", SortColumn::Size, true)),
                    )
                })
                .when(show_date, |row| {
                    row.child(
                        div()
                            .w(date_w)
                            .h_full()
                            .child(
                                sort_header("date", "Date", SortColumn::Modified, false)
                                    .pl(px(8.0)),
                            ),
                    )
                })
                .when(show_kind, |row| {
                    row.child(
                        div()
                            .w(px(106.0))
                            .h_full()
                            .child(sort_header("kind", "Kind", SortColumn::Kind, false)),
                    )
                })
                .when(show_perms, |row| {
                    row.child(
                        div()
                            .w(px(72.0))
                            .flex()
                            .justify_start()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("Permissions"),
                    )
                })
        })
        .child({
            let bounce_y = if is_remote {
                self.remote_bounce.visual
            } else {
                self.local_bounce.visual
            };
            div()
                .id(SharedString::from(format!("sftp-{side_id}-list-clip")))
                .relative()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .on_scroll(cx.listener(move |this, ev: &ScrollEvent, _, cx| {
                    this.handle_list_overscroll(side, ev, cx);
                }))
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .right_0()
                        .top(px(bounce_y))
                        .bottom(px(-bounce_y))
                        .child(list_body),
                )
        })
        .into_any_element()
    }

}
