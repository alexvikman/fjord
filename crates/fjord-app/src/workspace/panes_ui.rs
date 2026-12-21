//! Pane cards, recursive split-tree rendering, tab context menus, rename dialog, and overlay mount.

use super::*;

impl Workspace {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_pane_card(
        &self,
        tab_id: Uuid,
        pane_id: Uuid,
        entry: &PaneEntry,
        is_active: bool,
        multi_pane: bool,
        broadcast_active: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = &self.theme;
        let active_chrome = !multi_pane || is_active;
        let (header_info, bell_flash, is_logging, host_color_rgb, env_badge) = {
            let v = entry.view.read(cx);
            let hc = if self.config.highlight_colored_ssh_panes {
                host_color_hex(v.host_color())
            } else {
                None
            };
            let badge = if self.config.highlight_colored_ssh_panes {
                v.env_badge().cloned()
            } else {
                None
            };
            (
                v.pane_header_info(),
                v.is_bell_flash_active(),
                v.is_logging(),
                hc,
                badge,
            )
        };

        let host_accent: Option<gpui::Hsla> = host_color_rgb.map(|hex| rgb(hex).into());
        let border_color = if bell_flash {
            theme.accent
        } else if broadcast_active {
            rgb(0xf0a040).into()
        } else if let Some(accent) = host_accent {
            accent.opacity(if active_chrome { 0.82 } else { 0.48 })
        } else {
            theme.pane_border(multi_pane, is_active)
        };
        let header_bg = if let Some(accent) = host_accent {
            accent.opacity(if theme.is_ui_dark() {
                if active_chrome { 0.16 } else { 0.10 }
            } else if active_chrome {
                0.13
            } else {
                0.08
            })
        } else {
            theme.pane_header_bg(active_chrome)
        };
        let header_border = if let Some(accent) = host_accent {
            accent.opacity(if active_chrome { 0.36 } else { 0.22 })
        } else {
            theme.pane_header_border(active_chrome)
        };
        let title_color = if active_chrome {
            theme.text_primary
        } else {
            theme.text_secondary
        };
        let subtitle_color = theme.text_muted;
        let show_pane_tools = is_active;
        let dim_inactive = multi_pane && !is_active && self.config.dim_inactive_panes;

        div()
            .id(("pane-leaf", pane_id.as_u128() as usize))
            .group("pane-card")
            .flex()
            .flex_col()
            .size_full()
            .min_w_0()
            .min_h_0()
            .rounded(px(10.0))
            .overflow_hidden()
            .bg(theme.terminal_bg)
            .border_1()
            .border_color(border_color)
            .when(dim_inactive, |d| d.opacity(0.72))
            .child(
                div()
                    .id(("pane-header", pane_id.as_u128() as usize))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .h(px(PANE_HEADER_HEIGHT_PX))
                    .px(px(11.0))
                    .rounded_t(px(9.0))
                    .bg(header_bg)
                    .border_b_1()
                    .border_color(header_border)
                    .font_family(self.ui_font_family.clone())
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.focus_pane_by_id(tab_id, pane_id, window, cx);
                            this.focus_active_terminal(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .w(px(17.0))
                                    .h(px(17.0))
                                    .rounded(px(4.0))
                                    .bg(theme.pane_icon_bg())
                                    .border_1()
                                    .border_color(theme.pane_icon_border())
                                    .font_family(self.mono_font_family.clone())
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(title_color)
                                    .when(!active_chrome, |d| d.opacity(0.65))
                                    .child(header_info.app_icon),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(title_color)
                                    .child(header_info.app_name),
                            )
                            .when_some(env_badge, |row, badge| {
                                let badge_accent = host_accent.unwrap_or(theme.accent);
                                row.child(
                                    div()
                                        .flex_none()
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(badge_accent.opacity(0.20))
                                        .border_1()
                                        .border_color(badge_accent.opacity(0.55))
                                        .text_size(px(9.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(badge_accent)
                                        .child(badge),
                                )
                            })
                            .when(is_logging, |row| {
                                let rec_color: gpui::Hsla = rgb(0xe06c75).into();
                                row.child(
                                    div()
                                        .id(("pane-logging-pill", pane_id.as_u128() as usize))
                                        .flex_none()
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(rec_color.opacity(0.20))
                                        .border_1()
                                        .border_color(rec_color.opacity(0.55))
                                        .text_size(px(9.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rec_color)
                                        .cursor_pointer()
                                        .tooltip(action_tooltip(
                                            "Session logging active · Click to stop",
                                            None::<&'static str>,
                                            theme.clone(),
                                            self.ui_font_family.clone(),
                                        ))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, window, cx| {
                                                this.focus_pane_by_id(tab_id, pane_id, window, cx);
                                                this.toggle_active_session_logging(window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("● LOG"),
                                )
                            })
                            .when_some(header_info.subtitle, |row, sub| {
                                row.child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .font_family(self.mono_font_family.clone())
                                        .text_size(px(11.5))
                                        .text_color(subtitle_color)
                                        .when(!active_chrome, |d| d.opacity(0.7))
                                        .child(sub),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(3.0))
                                    .when(!show_pane_tools, |d| {
                                        d.opacity(0.0).group_hover("pane-card", |g| g.opacity(1.0))
                                    })
                                    .child(
                                        div()
                                            .id(("pane-split-right", pane_id.as_u128() as usize))
                                            .px(px(5.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .tooltip(action_tooltip(
                                                "Split Right",
                                                Some(if cfg!(target_os = "macos") {
                                                    "⌘D"
                                                } else {
                                                    "Ctrl+Shift+D"
                                                }),
                                                theme.clone(),
                                                self.ui_font_family.clone(),
                                            ))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    this.focus_pane_by_id(
                                                        tab_id, pane_id, window, cx,
                                                    );
                                                    this.split_active_pane_local(
                                                        SplitAxis::Vertical,
                                                        window,
                                                        cx,
                                                    );
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("◫"),
                                    )
                                    .child(
                                        div()
                                            .id(("pane-split-down", pane_id.as_u128() as usize))
                                            .px(px(5.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .tooltip(action_tooltip(
                                                "Split Down",
                                                Some(if cfg!(target_os = "macos") {
                                                    "⌘⇧D"
                                                } else {
                                                    "Ctrl+Shift+E"
                                                }),
                                                theme.clone(),
                                                self.ui_font_family.clone(),
                                            ))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    this.focus_pane_by_id(
                                                        tab_id, pane_id, window, cx,
                                                    );
                                                    this.split_active_pane_local(
                                                        SplitAxis::Horizontal,
                                                        window,
                                                        cx,
                                                    );
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("⬓"),
                                    )
                                    .when(multi_pane, |tools| {
                                        tools.child(
                                            div()
                                                .id(("pane-close-btn", pane_id.as_u128() as usize))
                                                .px(px(5.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .cursor_pointer()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_muted)
                                                .hover(|h| {
                                                    h.bg(theme.button_hover_bg)
                                                        .text_color(theme.text_primary)
                                                })
                                                .tooltip(action_tooltip(
                                                    "Close Pane",
                                                    None::<&'static str>,
                                                    theme.clone(),
                                                    self.ui_font_family.clone(),
                                                ))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, window, cx| {
                                                        this.close_pane_by_id(
                                                            tab_id, pane_id, window, cx,
                                                        );
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("×"),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id(("pane-status-dot", pane_id.as_u128() as usize))
                                    .flex_none()
                                    .w(px(16.0))
                                    .h(px(16.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .tooltip(action_tooltip(
                                        if header_info.is_exited {
                                            "Session Exited"
                                        } else if header_info.is_busy {
                                            "Command Running"
                                        } else {
                                            "Ready (Idle)"
                                        },
                                        None::<&'static str>,
                                        theme.clone(),
                                        self.ui_font_family.clone(),
                                    ))
                                    .child(if header_info.is_exited {
                                        div()
                                            .flex_none()
                                            .w(px(7.0))
                                            .h(px(7.0))
                                            .rounded_full()
                                            .bg(theme.status_exited)
                                            .into_any_element()
                                    } else if header_info.is_busy {
                                        div()
                                            .flex_none()
                                            .w(px(10.0))
                                            .h(px(10.0))
                                            .rounded_full()
                                            .border_2()
                                            .border_color(rgb(0x60a5fa))
                                            .into_any_element()
                                    } else {
                                        div()
                                            .flex_none()
                                            .w(px(7.0))
                                            .h(px(7.0))
                                            .rounded_full()
                                            .bg(theme.status_active)
                                            .when(!active_chrome, |d| d.opacity(0.6))
                                            .into_any_element()
                                    }),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(entry.view.clone()),
            )
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_pane_node(
        &self,
        tab_id: Uuid,
        node: &PaneNode<PaneEntry>,
        active_pane: Uuid,
        multi_pane: bool,
        broadcast_active: bool,
        avail_w: f32,
        avail_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            PaneNode::Leaf { id, value } => self.render_pane_card(
                tab_id,
                *id,
                value,
                *id == active_pane,
                multi_pane,
                broadcast_active,
                cx,
            ),
            PaneNode::Split {
                split_id,
                axis,
                ratio,
                first,
                second,
            } => {
                let split_id = *split_id;
                let axis = *axis;
                let ratio = *ratio;
                let is_dragging = self
                    .split_drag
                    .is_some_and(|d| d.split_id == split_id);
                let grip_color = if is_dragging {
                    self.theme.accent
                } else {
                    self.theme.pane_border(true, true)
                };
                let canvas_bg = self.theme.pane_canvas_bg();

                match axis {
                    SplitAxis::Vertical => {
                        let usable_w = (avail_w - SPLITTER_THICKNESS_PX).max(40.0);
                        let first_w = (usable_w * ratio).round().max(20.0);
                        let second_w = (usable_w - first_w).max(20.0);
                        let first_el = self.render_pane_node(
                            tab_id,
                            first,
                            active_pane,
                            multi_pane,
                            broadcast_active,
                            first_w,
                            avail_h,
                            cx,
                        );
                        let second_el = self.render_pane_node(
                            tab_id,
                            second,
                            active_pane,
                            multi_pane,
                            broadcast_active,
                            second_w,
                            avail_h,
                            cx,
                        );

                        div()
                            .flex()
                            .flex_row()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(first_w))
                                    .h_full()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(first_el),
                            )
                            .child(
                                div()
                                    .id(("splitter", split_id.as_u128() as usize))
                                    .group("split-handle")
                                    .flex_none()
                                    .w(px(SPLITTER_THICKNESS_PX))
                                    .h_full()
                                    .bg(canvas_bg)
                                    .cursor(CursorStyle::ResizeLeftRight)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                                            this.split_drag = Some(SplitDrag {
                                                split_id,
                                                axis: SplitAxis::Vertical,
                                                start_pos: f32::from(event.position.x),
                                                start_ratio: ratio,
                                                extent: usable_w,
                                            });
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(
                                        div()
                                            .w(px(2.0))
                                            .h(px(36.0))
                                            .rounded_full()
                                            .bg(grip_color)
                                            .when(!is_dragging, |d| {
                                                d.opacity(0.0)
                                                    .group_hover("split-handle", |g| g.opacity(0.85))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .h_full()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(second_el),
                            )
                            .into_any_element()
                    }
                    SplitAxis::Horizontal => {
                        let usable_h = (avail_h - SPLITTER_THICKNESS_PX).max(40.0);
                        let first_h = (usable_h * ratio).round().max(20.0);
                        let second_h = (usable_h - first_h).max(20.0);
                        let first_el = self.render_pane_node(
                            tab_id,
                            first,
                            active_pane,
                            multi_pane,
                            broadcast_active,
                            avail_w,
                            first_h,
                            cx,
                        );
                        let second_el = self.render_pane_node(
                            tab_id,
                            second,
                            active_pane,
                            multi_pane,
                            broadcast_active,
                            avail_w,
                            second_h,
                            cx,
                        );

                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_none()
                                    .h(px(first_h))
                                    .w_full()
                                    .min_h_0()
                                    .overflow_hidden()
                                    .child(first_el),
                            )
                            .child(
                                div()
                                    .id(("splitter", split_id.as_u128() as usize))
                                    .group("split-handle")
                                    .flex_none()
                                    .h(px(SPLITTER_THICKNESS_PX))
                                    .w_full()
                                    .bg(canvas_bg)
                                    .cursor(CursorStyle::ResizeUpDown)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                                            this.split_drag = Some(SplitDrag {
                                                split_id,
                                                axis: SplitAxis::Horizontal,
                                                start_pos: f32::from(event.position.y),
                                                start_ratio: ratio,
                                                extent: usable_h,
                                            });
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(
                                        div()
                                            .h(px(2.0))
                                            .w(px(36.0))
                                            .rounded_full()
                                            .bg(grip_color)
                                            .when(!is_dragging, |d| {
                                                d.opacity(0.0)
                                                    .group_hover("split-handle", |g| g.opacity(0.85))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .w_full()
                                    .min_h_0()
                                    .overflow_hidden()
                                    .child(second_el),
                            )
                            .into_any_element()
                    }
                }
            }
        }
    }

    pub(super) fn open_tab_context_menu(
        &mut self,
        tab_id: Uuid,
        pos: gpui::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            self.tab_context_menu = Some((tab_id, pos));
            cx.notify();
            return;
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let is_special = self.tabs[tab_idx].is_special();
        let tab_count = self.tabs.len();
        let has_others = tab_count > 1;
        let has_right = tab_idx + 1 < tab_count;

        let mut items = Vec::new();
        if !is_special {
            items.push(NativeMenuItem::action(1, "Rename Tab…"));
            items.push(NativeMenuItem::action(2, "Duplicate Tab"));
            items.push(NativeMenuItem::Separator);
            items.push(NativeMenuItem::action(3, "Split Vertically (Right)"));
            items.push(NativeMenuItem::action(4, "Split Horizontally (Down)"));
            items.push(NativeMenuItem::Separator);
        }
        items.push(NativeMenuItem::action(5, "Close Tab"));
        if has_others {
            items.push(NativeMenuItem::action(6, "Close Other Tabs"));
        }
        if has_right {
            items.push(NativeMenuItem::action(7, "Close Tabs to the Right"));
        }

        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self.tab_context_menu = None;
            self._tab_menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update_in(cx, |this, window, cx| {
                    let Some(cur_idx) = this.tabs.iter().position(|t| t.id == tab_id) else {
                        return;
                    };
                    match choice {
                        1 => {
                            this.select_tab(cur_idx, window, cx);
                            this.start_rename_tab(tab_id, window, cx);
                        }
                        2 => this.duplicate_tab_by_id(tab_id, window, cx),
                        3 => {
                            this.select_tab(cur_idx, window, cx);
                            this.split_active_pane_local(SplitAxis::Vertical, window, cx);
                        }
                        4 => {
                            this.select_tab(cur_idx, window, cx);
                            this.split_active_pane_local(SplitAxis::Horizontal, window, cx);
                        }
                        5 => this.close_tab_by_id(tab_id, window, cx),
                        6 => this.close_other_tabs(tab_id, window, cx),
                        7 => this.close_tabs_to_right(tab_id, window, cx),
                        _ => {}
                    }
                });
            }));
            cx.notify();
        }
    }

    pub(super) fn render_tab_context_menu(
        &self,
        tab_id: Uuid,
        pos: gpui::Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let tab_idx = self.tabs.iter().position(|t| t.id == tab_id)?;
        let is_settings = self.tabs[tab_idx].is_special();
        let tab_count = self.tabs.len();
        let has_others = tab_count > 1;
        let has_right = tab_idx + 1 < tab_count;
        let theme = self.theme.clone();
        let viewport = window.viewport_size();
        let menu_w = 212.0_f32;
        let left = f32::from(pos.x).clamp(8.0, (f32::from(viewport.width) - menu_w - 8.0).max(8.0));
        let top = f32::from(pos.y).max(self.theme.titlebar_height - 2.0);
        let rename_hint = if cfg!(target_os = "macos") {
            "⌘⇧R"
        } else {
            "Ctrl+Alt+R"
        };
        let split_right_hint = if cfg!(target_os = "macos") {
            "⌘D"
        } else {
            "Ctrl+Shift+D"
        };
        let split_down_hint = if cfg!(target_os = "macos") {
            "⌘⇧D"
        } else {
            "Ctrl+Shift+E"
        };
        let close_hint = if cfg!(target_os = "macos") {
            "⌘W"
        } else {
            "Ctrl+Shift+W"
        };

        let menu_row = |id_name: &'static str,
                        label: &'static str,
                        hint: Option<&'static str>,
                        danger: bool,
                        hover_bg: gpui::Hsla,
                        text_primary: gpui::Hsla,
                        text_muted: gpui::Hsla| {
            div()
                .id(id_name)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .px(px(9.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .cursor_default()
                .text_size(px(12.0))
                .text_color(text_primary)
                .hover(move |h| {
                    if danger {
                        h.bg(rgba(0xf8717124)).text_color(rgb(0xfca5a5))
                    } else {
                        h.bg(hover_bg).text_color(text_primary)
                    }
                })
                .child(label)
                .when_some(hint, |row, h_text| {
                    row.child(div().text_size(px(10.5)).text_color(text_muted).child(h_text))
                })
        };

        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let text_muted = theme.text_muted;
        let sep_color = theme.chrome_border;

        Some(
            div()
                .id("tab-context-menu-backdrop")
                .absolute()
                .inset_0()
                .cursor_default()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.tab_context_menu = None;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|this, _, _, cx| {
                        this.tab_context_menu = None;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .id("tab-context-menu")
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
                        .font_family(self.ui_font_family.clone())
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|_, _, _, cx| cx.stop_propagation()),
                        )
                        .when(!is_settings, |menu| {
                            menu.child(
                                menu_row(
                                    "tab-ctx-rename",
                                    "Rename Tab…",
                                    Some(rename_hint),
                                    false,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.select_tab(tab_idx, window, cx);
                                        this.start_rename_tab(tab_id, window, cx);
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child(
                                menu_row(
                                    "tab-ctx-duplicate",
                                    "Duplicate Tab",
                                    None,
                                    false,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.duplicate_tab_by_id(tab_id, window, cx);
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child(div().h(px(1.0)).mx(px(4.0)).my(px(2.0)).bg(sep_color))
                            .child(
                                menu_row(
                                    "tab-ctx-split-right",
                                    "Split Vertically (Right)",
                                    Some(split_right_hint),
                                    false,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.select_tab(tab_idx, window, cx);
                                        this.split_active_pane_local(
                                            SplitAxis::Vertical,
                                            window,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child(
                                menu_row(
                                    "tab-ctx-split-down",
                                    "Split Horizontally (Down)",
                                    Some(split_down_hint),
                                    false,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.select_tab(tab_idx, window, cx);
                                        this.split_active_pane_local(
                                            SplitAxis::Horizontal,
                                            window,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child(div().h(px(1.0)).mx(px(4.0)).my(px(2.0)).bg(sep_color))
                        })
                        .child(
                            menu_row(
                                "tab-ctx-close",
                                "Close Tab",
                                Some(close_hint),
                                true,
                                hover_bg,
                                text_primary,
                                text_muted,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.tab_context_menu = None;
                                    this.close_tab_by_id(tab_id, window, cx);
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .when(has_others, |menu| {
                            menu.child(
                                menu_row(
                                    "tab-ctx-close-others",
                                    "Close Other Tabs",
                                    None,
                                    true,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.close_other_tabs(tab_id, window, cx);
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                        })
                        .when(has_right, |menu| {
                            menu.child(
                                menu_row(
                                    "tab-ctx-close-right",
                                    "Close Tabs to the Right",
                                    None,
                                    true,
                                    hover_bg,
                                    text_primary,
                                    text_muted,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.tab_context_menu = None;
                                        this.close_tabs_to_right(tab_id, window, cx);
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                        }),
                )
                .into_any_element(),
        )
    }

    pub(super) fn render_rename_tab_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (_, field) = self.renaming_tab.as_ref()?;
        let theme = self.theme.clone();
        let rename_weak = cx.entity().downgrade();

        Some(
            div()
                .id("rename-tab-backdrop")
                .absolute()
                .inset_0()
                .bg(theme.overlay_backdrop)
                .flex()
                .items_center()
                .justify_center()
                .font_family(self.ui_font_family.clone())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        this.cancel_rename_tab(window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .id("rename-tab-modal")
                        .w(px(380.0))
                        .rounded(px(10.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(theme.modal_border())
                        .shadow_lg()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|_, _, _, cx| cx.stop_propagation()),
                        )
                        .child(
                            div()
                                .px(px(16.0))
                                .py(px(12.0))
                                .border_b_1()
                                .border_color(theme.chrome_border)
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child("Rename Tab"),
                                )
                                .child(
                                    div()
                                        .id("rename-tab-close")
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .w(px(22.0))
                                        .h(px(22.0))
                                        .rounded(px(5.0))
                                        .cursor_pointer()
                                        .text_size(px(14.0))
                                        .text_color(theme.text_muted)
                                        .hover(|h| {
                                            h.bg(theme.button_hover_bg)
                                                .text_color(theme.text_primary)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.cancel_rename_tab(window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("×"),
                                ),
                        )
                        .child(
                            div()
                                .px(px(16.0))
                                .py(px(14.0))
                                .flex()
                                .flex_col()
                                .gap(px(7.0))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_secondary)
                                        .child("Tab name"),
                                )
                                .child(
                                    div()
                                        .track_focus(&self.rename_focus_handle)
                                        .on_key_down(cx.listener(Self::on_rename_key_down))
                                        .w_full()
                                        .child(render_text_field(
                                            "rename-tab-input",
                                            field,
                                            "Automatic tab name",
                                            true,
                                            TextFieldStyle {
                                                font_family: self.ui_font_family.clone(),
                                                font_size: px(12.5),
                                                height: px(34.0),
                                                padding_x: px(10.0),
                                                radius: px(6.0),
                                                bg: theme.modal_input_bg(),
                                                border: theme.pane_border(true, true),
                                                focused_border: theme.pane_border(true, true),
                                                text_color: theme.text_primary,
                                                placeholder_color: theme.text_muted,
                                                caret_color: theme.text_primary,
                                                selection_bg: theme.accent.opacity(0.32),
                                                masked: false,
                                            },
                                            move |window, cx| {
                                                if let Some(entity) = rename_weak.upgrade() {
                                                    entity.update(cx, |this, cx| {
                                                        this.rename_focus_handle.focus(window, cx);
                                                        cx.notify();
                                                    });
                                                }
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child("Leave empty to restore the automatic name."),
                                ),
                        )
                        .child(
                            div()
                                .px(px(16.0))
                                .py(px(11.0))
                                .border_t_1()
                                .border_color(theme.chrome_border)
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("rename-tab-cancel")
                                        .px(px(12.0))
                                        .py(px(5.0))
                                        .rounded(px(6.0))
                                        .bg(theme.chrome_bg)
                                        .border_1()
                                        .border_color(theme.tab_border)
                                        .cursor_pointer()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.cancel_rename_tab(window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Cancel"),
                                )
                                .child(
                                    div()
                                        .id("rename-tab-save")
                                        .px(px(14.0))
                                        .py(px(5.0))
                                        .rounded(px(6.0))
                                        .bg(theme.accent)
                                        .cursor_pointer()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.accent_fg)
                                        .hover(|h| h.opacity(0.92))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.commit_rename_tab(window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Save"),
                                ),
                        ),
                )
                .into_any_element(),
        )
    }

    pub(super) fn render_overlay(&self) -> Option<AnyElement> {
        match &self.overlay {
            Some(ActiveOverlay::ConnectionManager { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::QuickConnect { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::CommandPalette { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::Tools { view, .. }) => Some(view.clone().into_any_element()),
            None => None,
        }
    }
}


