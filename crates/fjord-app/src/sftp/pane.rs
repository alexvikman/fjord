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
                let count = self.cached_remote_view.len();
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
                    self.remote_list_view
                        .clone()
                        .cached(StyleRefinement::default().size_full())
                        .into_any_element()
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
            let count = self.cached_local_view.len();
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
                self.local_list_view
                    .clone()
                    .cached(StyleRefinement::default().size_full())
                    .into_any_element()
            }
        };

        let active_drop_target = self
            .drop_target
            .as_ref()
            .filter(|dt| dt.side == side)
            .cloned();
        let is_drop_active = active_drop_target.is_some();

        let mut pane = div()
            .id(SharedString::from(format!("sftp-pane-{side_id}")))
            .relative()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(theme.modal_bg())
            .border_1()
            .border_color(if is_drop_active {
                theme.accent
            } else if is_focused {
                theme.accent.opacity(0.65)
            } else {
                theme.modal_border()
            })
            .rounded(px(8.0))
            .overflow_hidden()
            .can_drop(move |dragged, _window, _cx| {
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                if let Some(handle) = dragged.downcast_ref::<SftpDragHandle>() {
                    return handle.source_side != side;
                }
                is_remote && dragged.is::<ExternalPaths>()
            })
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
            )
            .on_mouse_down(
                MouseButton::Navigate(gpui::NavigationDirection::Back),
                cx.listener(move |this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.context_menu = None;
                    this.go_back(side, cx);
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Navigate(gpui::NavigationDirection::Forward),
                cx.listener(move |this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.context_menu = None;
                    this.go_forward(side, cx);
                    cx.stop_propagation();
                }),
            );

        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            pane = pane
                .on_drag_move(cx.listener(
                    move |this, event: &gpui::DragMoveEvent<SftpDragHandle>, _, cx| {
                        let handle = event.drag(cx);
                        if handle.source_side == side {
                            return;
                        }
                        if event.bounds.contains(&event.event.position) {
                            let count = handle.payload().map_or(1, |p| p.count.max(1));
                            this.update_drop_target(side, event.event.position, count, cx);
                        } else {
                            this.clear_drop_target_for(Some(side), cx);
                        }
                    },
                ))
                .on_drop(cx.listener(move |this, handle: &SftpDragHandle, _, cx| {
                    if handle.source_side == side {
                        return;
                    }
                    if let Some(payload) = handle.payload() {
                        this.handle_internal_drop(payload, side, cx);
                    } else {
                        this.clear_drop_target_for(Some(side), cx);
                    }
                }));
        }

        // Capture live window-space bounds of both panes so native OS drags (Remote -> Local
        // and Local -> Remote) can highlight target folders live and accept drops directly back
        // into either pane (including when empty or when panes are swapped).
        let bounds_slot = if is_remote {
            Rc::clone(&self.remote_pane_bounds)
        } else {
            Rc::clone(&self.local_pane_bounds)
        };
        pane = pane.child(
            div().absolute().inset_0().child(
                canvas(
                    move |bounds, _window, _cx| {
                        *bounds_slot.borrow_mut() = Some(bounds);
                    },
                    |_, _, _, _| {},
                )
                .size_full(),
            ),
        );

        // Allow dropping files/folders from Finder/Explorer onto the Remote pane to upload them.
        if is_remote {
            pane = pane
                .on_drag_move(cx.listener(|this, event: &gpui::DragMoveEvent<ExternalPaths>, _, cx| {
                    if event.bounds.contains(&event.event.position) {
                        let count = event.drag(cx).paths().len().max(1);
                        this.update_drop_target(PaneSide::Remote, event.event.position, count, cx);
                    } else {
                        this.clear_drop_target_for(Some(PaneSide::Remote), cx);
                    }
                }))
                .on_drop(cx.listener(|this, dropped: &ExternalPaths, window, cx| {
                    let paths = dropped.paths().to_vec();
                    this.handle_external_paths_drop(paths, window.mouse_position(), cx);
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
                .child({
                    let can_back = self.can_go_back(side);
                    div()
                        .id(SharedString::from(format!("sftp-{side_id}-back")))
                        .w(px(22.0))
                        .h(px(24.0))
                        .rounded(px(5.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(13.0))
                        .text_color(if can_back {
                            theme.text_secondary
                        } else {
                            theme.text_muted.opacity(0.4)
                        })
                        .when(can_back, |b| {
                            b.cursor_pointer()
                                .hover(|h| h.bg(theme.tab_hover_bg).text_color(theme.text_primary))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.focus_handle.focus(window, cx);
                                        this.focused_pane = side;
                                        this.go_back(side, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                        })
                        .child("‹")
                })
                .child({
                    let can_fwd = self.can_go_forward(side);
                    div()
                        .id(SharedString::from(format!("sftp-{side_id}-forward")))
                        .w(px(22.0))
                        .h(px(24.0))
                        .rounded(px(5.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(13.0))
                        .text_color(if can_fwd {
                            theme.text_secondary
                        } else {
                            theme.text_muted.opacity(0.4)
                        })
                        .when(can_fwd, |b| {
                            b.cursor_pointer()
                                .hover(|h| h.bg(theme.tab_hover_bg).text_color(theme.text_primary))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.focus_handle.focus(window, cx);
                                        this.focused_pane = side;
                                        this.go_forward(side, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                        })
                        .child("›")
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
        .child(div().flex_1().min_h_0().w_full().child(list_body))
        .when_some(active_drop_target, |pane, dt| {
            pane.child(
                div()
                    .absolute()
                    .left(px(0.0))
                    .right(px(0.0))
                    .bottom(px(12.0))
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(theme.accent)
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.accent_fg)
                            .shadow_md()
                            .child(dt.label),
                    ),
            )
        })
        .into_any_element()
    }

}
