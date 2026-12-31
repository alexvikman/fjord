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
        let pane_bounds_ref = Rc::clone(&self.pane_bounds);
        let mcp_share = global_broker().shared_session_info(pane_id);
        let mcp_banner: Option<AnyElement> = mcp_share.as_ref().map(|info| {
            let is_local = info.kind == SessionTargetKind::Local;
            let mins = info.remaining_secs().div_ceil(60);
            let ro_auto = info.allow_readonly_auto_approve;
            let ro_allowed = self.config.mcp_allow_readonly_auto_approve;
            let accent_hex = if is_local { 0xd97706 } else { 0x2563eb };
            div()
                .flex_none()
                .h(px(26.0))
                .px(px(10.0))
                .bg(if is_local {
                    rgba(0xd9770624)
                } else {
                    rgba(0x2563eb24)
                })
                .border_b_1()
                .border_color(rgb(accent_hex))
                .font_family(self.ui_font_family.clone())
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(4.0))
                                .bg(rgb(accent_hex))
                                .text_size(px(9.5))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(0xffffff))
                                .child(if is_local { "MCP · LOCAL" } else { "MCP · SSH" }),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(theme.text_primary)
                                .child(format!("Shared with MCP ({mins}m left)")),
                        )
                        .when(info.active_ops > 0, |row| {
                            row.child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(rgb(0x4ade80))
                                    .child(format!("· {} running", info.active_ops)),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .when(ro_allowed, |row| {
                            row.child(
                                div()
                                    .id(("mcp-banner-ro", pane_id.as_u128() as usize))
                                    .px(px(6.0))
                                    .py(px(1.5))
                                    .rounded(px(4.0))
                                    .bg(if ro_auto {
                                        gpui::Hsla::from(rgba(0x22c55e30))
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if ro_auto {
                                        gpui::Hsla::from(rgb(0x22c55e))
                                    } else {
                                        theme.chrome_border
                                    })
                                    .text_size(px(10.0))
                                    .text_color(if ro_auto {
                                        gpui::Hsla::from(rgb(0x4ade80))
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |_, _, _, cx| {
                                            global_broker()
                                                .set_session_readonly_auto_approve(pane_id, !ro_auto);
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if ro_auto {
                                        "RO Auto: ON"
                                    } else {
                                        "RO Auto: OFF"
                                    }),
                            )
                        })
                        .child(
                            div()
                                .id(("mcp-banner-log", pane_id.as_u128() as usize))
                                .px(px(6.0))
                                .py(px(1.5))
                                .rounded(px(4.0))
                                .bg(theme.chrome_bg)
                                .border_1()
                                .border_color(theme.chrome_border)
                                .text_size(px(10.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, window, cx| {
                                        this.open_mcp_activity_log(window, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Activity"),
                        )
                        .child(
                            div()
                                .id(("mcp-banner-revoke", pane_id.as_u128() as usize))
                                .px(px(6.0))
                                .py(px(1.5))
                                .rounded(px(4.0))
                                .bg(rgb(0xdc2626))
                                .text_size(px(10.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xffffff))
                                .cursor_pointer()
                                .hover(|h| h.opacity(0.9))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.toggle_share_pane_with_mcp(pane_id, window, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Revoke"),
                        ),
                )
                .into_any_element()
        });

        // Single-pane tabs (and multi-pane tabs in Seamless mode) render edge-to-edge without an
        // outer card border or permanent pane header bar. Pane Cards mode introduces rounded cards
        // and headers when multiple panes are visible.
        if !multi_pane || self.config.seamless_panes {
            let dim_inactive = multi_pane && !is_active && self.config.dim_inactive_panes;
            let top_accent: Option<gpui::Hsla> = if broadcast_active {
                Some(rgb(0xf0a040).into())
            } else {
                host_accent.map(|c| c.opacity(if active_chrome { 0.88 } else { 0.45 }))
            };
            let show_corner_badges = is_logging || (multi_pane && env_badge.is_some());
            return div()
                .id(("pane-leaf", pane_id.as_u128() as usize))
                .relative()
                .flex()
                .flex_col()
                .size_full()
                .min_w_0()
                .min_h_0()
                .overflow_hidden()
                .bg(theme.terminal_bg)
                .child(
                    canvas(
                        move |bounds, _, _| {
                            pane_bounds_ref.borrow_mut().insert(pane_id, bounds);
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .inset_0()
                    .size_full(),
                )
                .when_some(mcp_banner, |el, banner| el.child(banner))
                .child(
                    div()
                        .flex_1()
                        .w_full()
                        .min_h_0()
                        .overflow_hidden()
                        .when(dim_inactive, |d| d.opacity(0.68))
                        .child(entry.view.clone()),
                )
                .when_some(top_accent, |el, accent| {
                    el.child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .right_0()
                            .h(px(2.0))
                            .bg(accent),
                    )
                })
                .when(show_corner_badges, |el| {
                    let badge_accent = host_accent.unwrap_or(theme.accent);
                    let env_label: Option<SharedString> = env_badge.map(|badge| match &header_info.subtitle {
                        Some(sub) if !sub.is_empty() => format!("{badge} · {sub}").into(),
                        _ => badge,
                    });
                    el.child(
                        div()
                            .absolute()
                            .top(px(7.0))
                            .right(px(9.0))
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .font_family(self.ui_font_family.clone())
                            .when(dim_inactive, |d| d.opacity(0.72))
                            .when_some(env_label, |row, label| {
                                row.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.5))
                                        .rounded(px(4.5))
                                        .bg(badge_accent.opacity(0.16))
                                        .border_1()
                                        .border_color(badge_accent.opacity(0.42))
                                        .text_size(px(9.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(badge_accent)
                                        .child(label),
                                )
                            })
                            .when(is_logging, |row| {
                                let rec_color: gpui::Hsla = rgb(0xe06c75).into();
                                row.child(
                                    div()
                                        .id(("pane-logging-pill", pane_id.as_u128() as usize))
                                        .px(px(6.0))
                                        .py(px(1.5))
                                        .rounded(px(4.5))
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
                            }),
                    )
                })
                .when(bell_flash, |el| {
                    el.child(
                        div()
                            .absolute()
                            .inset_0()
                            .bg(theme.text_primary.opacity(0.055)),
                    )
                })
                .into_any_element();
        }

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
        let is_being_dragged = self.dock_drag.as_ref().is_some_and(|d| {
            d.active
                && matches!(
                    d.source,
                    DockDragSource::Pane {
                        pane_id: src_pane, ..
                    } if src_pane == pane_id
                )
        });
        let drag_pane_label: SharedString = match &header_info.subtitle {
            Some(sub) if !sub.is_empty() => format!("{} · {}", header_info.app_name, sub).into(),
            _ => header_info.app_name.clone(),
        };

        div()
            .id(("pane-leaf", pane_id.as_u128() as usize))
            .group("pane-card")
            .relative()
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
            .when(is_being_dragged, |d| d.opacity(0.55))
            .when(!is_being_dragged && dim_inactive, |d| d.opacity(0.72))
            .child(
                canvas(
                    move |bounds, _, _| {
                        pane_bounds_ref.borrow_mut().insert(pane_id, bounds);
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .inset_0()
                .size_full(),
            )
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
                    .cursor(CursorStyle::OpenHand)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                            this.focus_pane_by_id(tab_id, pane_id, window, cx);
                            this.focus_active_terminal(window, cx);
                            this.dock_drag = Some(DockDragState {
                                source: DockDragSource::Pane {
                                    tab_id,
                                    pane_id,
                                    label: drag_pane_label.clone(),
                                },
                                start_pos: event.position,
                                current_pos: event.position,
                                active: false,
                                target: None,
                            });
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
                                            .id(("pane-connect-ssh", pane_id.as_u128() as usize))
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
                                                "Connect SSH in This Pane…",
                                                None::<&'static str>,
                                                theme.clone(),
                                                self.ui_font_family.clone(),
                                            ))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    this.focus_pane_by_id(
                                                        tab_id, pane_id, window, cx,
                                                    );
                                                    this.open_connection_manager_for_pane(
                                                        Some((tab_id, pane_id)),
                                                        window,
                                                        cx,
                                                    );
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("⇄"),
                                    )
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
                            .when(header_info.is_exited || header_info.is_busy, |row| {
                                row.child(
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
                                            } else {
                                                "Command Running"
                                            },
                                            None::<&'static str>,
                                            theme.clone(),
                                            self.ui_font_family.clone(),
                                        ))
                                        .child(if header_info.is_exited {
                                            div()
                                                .flex_none()
                                                .text_size(px(11.0))
                                                .text_color(theme.status_exited)
                                                .child("⊘")
                                                .into_any_element()
                                        } else {
                                            div()
                                                .flex_none()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded_full()
                                                .border_2()
                                                .border_color(rgb(0x60a5fa))
                                                .into_any_element()
                                        }),
                                )
                            }),
                    ),
            )
            .when_some(mcp_banner, |el, banner| el.child(banner))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(entry.view.clone())
                    .when(bell_flash, |el| {
                        el.child(
                            div()
                                .absolute()
                                .inset_0()
                                .bg(theme.text_primary.opacity(0.055)),
                        )
                    }),
            )
            .into_any_element()
    }

    /// Render the directional drop-zone highlight and floating drag ghost while actively dragging
    /// a pane header or tab pill to dock/split/swap/detach.
    pub(super) fn render_dock_drag_overlay(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let drag = self.dock_drag.as_ref().filter(|d| d.active)?;
        let theme = &self.theme;
        let accent = theme.accent;

        let (source_label, is_tab_drag) = match &drag.source {
            DockDragSource::Pane { label, .. } => (label.clone(), false),
            DockDragSource::Tab { label, .. } => (label.clone(), true),
        };

        let pane_preview = match drag.target {
            Some(DockDropTarget::Pane { pane_id, zone, .. }) => {
                self.pane_bounds.borrow().get(&pane_id).copied().map(|b| {
                    let x0 = f32::from(b.origin.x);
                    let y0 = f32::from(b.origin.y);
                    let w = f32::from(b.size.width);
                    let h = f32::from(b.size.height);
                    let (rx, ry, rw, rh) = match zone {
                        PaneDropZone::Left => (x0 + 3.0, y0 + 3.0, (w * 0.5 - 5.0).max(16.0), (h - 6.0).max(16.0)),
                        PaneDropZone::Right => (
                            x0 + w * 0.5 + 2.0,
                            y0 + 3.0,
                            (w * 0.5 - 5.0).max(16.0),
                            (h - 6.0).max(16.0),
                        ),
                        PaneDropZone::Top => (x0 + 3.0, y0 + 3.0, (w - 6.0).max(16.0), (h * 0.5 - 5.0).max(16.0)),
                        PaneDropZone::Bottom => (
                            x0 + 3.0,
                            y0 + h * 0.5 + 2.0,
                            (w - 6.0).max(16.0),
                            (h * 0.5 - 5.0).max(16.0),
                        ),
                        PaneDropZone::Center => (x0 + 6.0, y0 + 6.0, (w - 12.0).max(16.0), (h - 12.0).max(16.0)),
                    };
                    div()
                        .absolute()
                        .left(px(rx))
                        .top(px(ry))
                        .w(px(rw))
                        .h(px(rh))
                        .rounded(px(9.0))
                        .bg(accent.opacity(0.18))
                        .border_2()
                        .border_color(accent)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            div()
                                .px(px(10.0))
                                .py(px(5.0))
                                .rounded(px(6.0))
                                .bg(theme.modal_bg())
                                .border_1()
                                .border_color(accent)
                                .shadow_md()
                                .font_family(self.ui_font_family.clone())
                                .text_size(px(11.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child(zone.label()),
                        )
                })
            }
            _ => None,
        };

        let hint: Option<&'static str> = match drag.target {
            Some(DockDropTarget::Pane { zone, .. }) => Some(zone.label()),
            Some(DockDropTarget::TabPill { .. }) => Some("Move into Tab"),
            Some(DockDropTarget::NewTab) => Some("Detach to New Tab"),
            None if is_tab_drag => None,
            None => Some("Drop on pane or tab bar"),
        };

        let vp = window.viewport_size();
        let max_ghost_x = (f32::from(vp.width) - 270.0).max(8.0);
        let max_ghost_y = (f32::from(vp.height) - 38.0).max(8.0);
        let ghost_x = (f32::from(drag.current_pos.x) + 14.0).clamp(8.0, max_ghost_x);
        let ghost_y = (f32::from(drag.current_pos.y) + 14.0).clamp(8.0, max_ghost_y);

        // Attach mouse move/up handlers directly on this full-window occluding overlay:
        // `.occlude()` blocks underlying panes/TUI apps from capturing drag motion, which also
        // prevents the parent `Workspace` root hitbox from testing as hovered.
        Some(
            div()
                .id("dock-drag-overlay")
                .occlude()
                .absolute()
                .inset_0()
                .size_full()
                .cursor(CursorStyle::ClosedHand)
                .on_mouse_move(cx.listener(|this, event, window, cx| {
                    this.record_activity();
                    this.on_split_mouse_move(event, window, cx);
                }))
                .on_mouse_up(MouseButton::Left, cx.listener(Self::on_split_mouse_up))
                .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_split_mouse_up))
                .when_some(pane_preview, |root, prev| root.child(prev))
                .child(
                    div()
                        .absolute()
                        .left(px(ghost_x))
                        .top(px(ghost_y))
                        .max_w(px(260.0))
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(7.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(accent)
                        .shadow_lg()
                        .font_family(self.ui_font_family.clone())
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_size(px(11.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(source_label),
                        )
                        .when_some(hint, |row, h| {
                            row.child(
                                div()
                                    .flex_none()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(accent.opacity(0.18))
                                    .text_size(px(10.0))
                                    .text_color(accent)
                                    .child(h),
                            )
                        }),
                )
                .into_any_element(),
        )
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
                let seamless = self.config.seamless_panes;
                let splitter_px = if seamless {
                    SEAMLESS_SPLITTER_THICKNESS_PX
                } else {
                    SPLITTER_THICKNESS_PX
                };
                let grip_color = if is_dragging {
                    self.theme.accent
                } else {
                    self.theme.pane_border(true, true)
                };
                let hairline_color = if is_dragging {
                    self.theme.accent
                } else {
                    self.theme.chrome_border
                };
                let hover_accent = self.theme.accent;
                let canvas_bg = if seamless {
                    self.theme.terminal_bg
                } else {
                    self.theme.pane_canvas_bg()
                };

                match axis {
                    SplitAxis::Vertical => {
                        let usable_w = (avail_w - splitter_px).max(40.0);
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
                                    .w(px(splitter_px))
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
                                    .child(if seamless {
                                        div()
                                            .w(px(if is_dragging { 2.0 } else { 1.0 }))
                                            .h_full()
                                            .bg(hairline_color)
                                            .when(!is_dragging, |d| {
                                                d.group_hover("split-handle", move |g| {
                                                    g.w(px(2.0)).bg(hover_accent)
                                                })
                                            })
                                            .into_any_element()
                                    } else {
                                        div()
                                            .w(px(2.0))
                                            .h(px(36.0))
                                            .rounded_full()
                                            .bg(grip_color)
                                            .when(!is_dragging, |d| {
                                                d.opacity(0.0)
                                                    .group_hover("split-handle", |g| g.opacity(0.85))
                                            })
                                            .into_any_element()
                                    }),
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
                        let usable_h = (avail_h - splitter_px).max(40.0);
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
                                    .h(px(splitter_px))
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
                                    .child(if seamless {
                                        div()
                                            .h(px(if is_dragging { 2.0 } else { 1.0 }))
                                            .w_full()
                                            .bg(hairline_color)
                                            .when(!is_dragging, |d| {
                                                d.group_hover("split-handle", move |g| {
                                                    g.h(px(2.0)).bg(hover_accent)
                                                })
                                            })
                                            .into_any_element()
                                    } else {
                                        div()
                                            .h(px(2.0))
                                            .w(px(36.0))
                                            .rounded_full()
                                            .bg(grip_color)
                                            .when(!is_dragging, |d| {
                                                d.opacity(0.0)
                                                    .group_hover("split-handle", |g| g.opacity(0.85))
                                            })
                                            .into_any_element()
                                    }),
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
                .occlude()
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
                .occlude()
                .track_focus(&self.rename_focus_handle)
                .on_key_down(cx.listener(Self::on_rename_key_down))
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
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|this, _, window, cx| {
                        this.cancel_rename_tab(window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .id("rename-tab-modal")
                        .occlude()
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
                            cx.listener(|this, _, window, cx| {
                                this.rename_focus_handle.focus(window, cx);
                                cx.stop_propagation();
                            }),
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
            Some(ActiveOverlay::QuickConnect { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::CommandPalette { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::Tools { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::SshEventLog { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::McpActivityLog { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            None => None,
        }
    }
}


