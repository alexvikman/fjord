//! Integrated titlebar, Windows window controls, cross-platform app menu, and tab strip.

use super::*;

impl Workspace {
    pub(super) fn render_setup_titlebar(&self, window: &Window) -> impl IntoElement {
        let theme = self.theme.clone();
        // Keep `WindowControlArea::Drag` strictly on the non-button drag region so it never
        // shadows Windows caption button hitboxes (`Min`, `Max`, `Close`) in GPUI's front-to-back
        // hit-test order.
        let bar = div()
            .id("setup-titlebar")
            .flex()
            .items_center()
            .w_full()
            .h(px(36.0))
            .bg(theme.chrome_bg)
            .font_family(self.ui_font_family.clone())
            .child(
                div()
                    .id("setup-titlebar-drag")
                    .window_control_area(WindowControlArea::Drag)
                    .when(cfg!(target_os = "macos"), |el| {
                        el.on_mouse_down(MouseButton::Left, |event, window, cx| {
                            if event.click_count >= 2 {
                                window.titlebar_double_click();
                            } else {
                                window.start_window_move();
                            }
                            cx.stop_propagation();
                        })
                    })
                    .flex_1()
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_muted)
                            .child("Fjord Setup"),
                    ),
            );

        #[cfg(target_os = "windows")]
        let bar = bar.child(self.render_windows_controls(window));
        #[cfg(not(target_os = "windows"))]
        let _ = window;

        bar
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(super) fn render_windows_controls(&self, window: &Window) -> impl IntoElement {
        #[derive(Clone, Copy)]
        enum CaptionGlyph {
            Minimize,
            Maximize,
            Restore,
            Close,
        }

        fn caption_glyph_canvas(glyph: CaptionGlyph) -> impl IntoElement {
            canvas(
                move |_bounds, _window, _cx| {},
                move |bounds: Bounds<Pixels>, _, window, _cx| {
                    let color = window.text_style().color;
                    let x0 = f32::from(bounds.origin.x);
                    let y0 = f32::from(bounds.origin.y);
                    let mut pb = PathBuilder::stroke(px(match glyph {
                        CaptionGlyph::Close => 1.15,
                        _ => 1.0,
                    }));
                    match glyph {
                        CaptionGlyph::Minimize => {
                            pb.move_to(point(px(x0), px(y0 + 5.0)));
                            pb.line_to(point(px(x0 + 10.0), px(y0 + 5.0)));
                        }
                        CaptionGlyph::Maximize => {
                            pb.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 9.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 9.5), px(y0 + 9.5)));
                            pb.line_to(point(px(x0 + 0.5), px(y0 + 9.5)));
                            pb.line_to(point(px(x0 + 0.5), px(y0 + 0.5)));
                        }
                        CaptionGlyph::Restore => {
                            // Back window top-right outline
                            pb.move_to(point(px(x0 + 2.5), px(y0 + 2.5)));
                            pb.line_to(point(px(x0 + 2.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 9.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 9.5), px(y0 + 7.5)));
                            pb.line_to(point(px(x0 + 7.5), px(y0 + 7.5)));
                            // Front window square
                            pb.move_to(point(px(x0 + 0.5), px(y0 + 2.5)));
                            pb.line_to(point(px(x0 + 7.5), px(y0 + 2.5)));
                            pb.line_to(point(px(x0 + 7.5), px(y0 + 9.5)));
                            pb.line_to(point(px(x0 + 0.5), px(y0 + 9.5)));
                            pb.line_to(point(px(x0 + 0.5), px(y0 + 2.5)));
                        }
                        CaptionGlyph::Close => {
                            pb.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 9.5), px(y0 + 9.5)));
                            pb.move_to(point(px(x0 + 9.5), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + 0.5), px(y0 + 9.5)));
                        }
                    }
                    if let Ok(path) = pb.build() {
                        window.paint_path(path, color);
                    }
                },
            )
            .w(px(10.0))
            .h(px(10.0))
        }

        let theme = self.theme.clone();
        let is_maximized = window.is_maximized();
        let hover_bg: gpui::Hsla = if theme.is_dark() {
            rgba(0xffffff1a).into()
        } else {
            rgba(0x00000014).into()
        };

        div()
            .flex_none()
            .flex()
            .items_center()
            .h_full()
            .child(
                div()
                    .id("win-min")
                    .window_control_area(WindowControlArea::Min)
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.0))
                    .h_full()
                    .text_color(theme.text_primary)
                    .hover(move |h| h.bg(hover_bg))
                    .child(caption_glyph_canvas(CaptionGlyph::Minimize)),
            )
            .child(
                div()
                    .id("win-max")
                    .window_control_area(WindowControlArea::Max)
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.0))
                    .h_full()
                    .text_color(theme.text_primary)
                    .hover(move |h| h.bg(hover_bg))
                    .child(caption_glyph_canvas(if is_maximized {
                        CaptionGlyph::Restore
                    } else {
                        CaptionGlyph::Maximize
                    })),
            )
            .child(
                div()
                    .id("win-close")
                    .window_control_area(WindowControlArea::Close)
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.0))
                    .h_full()
                    .text_color(theme.text_primary)
                    .hover(|h| h.bg(gpui::rgb(0xc42b1c)).text_color(gpui::white()))
                    .child(caption_glyph_canvas(CaptionGlyph::Close)),
            )
    }

    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub(super) fn render_app_menu_dropdown(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let top_offset = theme.titlebar_height + 4.0;
        let bg = theme.modal_bg();
        let border = theme.modal_border();
        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let text_muted = theme.text_muted;

        let sep = || {
            div()
                .w_full()
                .h(px(1.0))
                .my(px(4.0))
                .bg(border)
        };

        type MenuActionFn = Box<dyn Fn(&mut Workspace, &mut Window, &mut Context<Workspace>)>;

        let active_submenu = self.app_menu_submenu;

        let menu_item = |id: &'static str,
                         label: &'static str,
                         shortcut: &'static str,
                         close_submenu_on_hover: bool,
                         on_pick: MenuActionFn| {
            div()
                .id(id)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .text_size(px(12.0))
                .text_color(text_primary)
                .cursor_pointer()
                .hover(move |h| h.bg(hover_bg))
                .when(close_submenu_on_hover, |el| {
                    el.on_hover(cx.listener(|this, hovered, _, cx| {
                        if *hovered && this.app_menu_submenu.is_some() {
                            this.app_menu_submenu = None;
                            cx.notify();
                        }
                    }))
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.app_menu_open = false;
                        this.app_menu_submenu = None;
                        on_pick(this, window, cx);
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .child(label)
                .when(!shortcut.is_empty(), |row| {
                    row.child(
                        div()
                            .text_size(px(11.0))
                            .text_color(text_muted)
                            .child(shortcut),
                    )
                })
        };

        let submenu_trigger = |id: &'static str, label: &'static str, target: AppMenuSubmenu| {
            let is_open = active_submenu == Some(target);
            div()
                .id(id)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .text_size(px(12.0))
                .text_color(text_primary)
                .when(is_open, |row| row.bg(hover_bg))
                .cursor_pointer()
                .hover(move |h| h.bg(hover_bg))
                .on_hover(cx.listener(move |this, hovered, _, cx| {
                    if *hovered && this.app_menu_submenu != Some(target) {
                        this.app_menu_submenu = Some(target);
                        cx.notify();
                    }
                }))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.app_menu_submenu = if this.app_menu_submenu == Some(target) {
                            None
                        } else {
                            Some(target)
                        };
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .child(label)
                .child(div().text_size(px(11.0)).text_color(text_muted).child("▸"))
        };

        let submenu_panel = active_submenu.map(|sub| {
            let sub_top = match sub {
                AppMenuSubmenu::File => top_offset,
                AppMenuSubmenu::Connections => top_offset + 28.0,
                AppMenuSubmenu::Terminal => top_offset + 56.0,
            };
            let mut panel = div()
                .id("app-submenu-popup")
                .absolute()
                .top(px(sub_top))
                .left(px(236.0))
                .w(px(268.0))
                .p(px(5.0))
                .rounded(px(8.0))
                .bg(bg)
                .border_1()
                .border_color(border)
                .shadow_lg()
                .font_family(self.ui_font_family.clone())
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                });

            panel = match sub {
                AppMenuSubmenu::File => panel
                    .child(menu_item(
                        "menu-new-tab",
                        "New Local Tab",
                        "Ctrl+Shift+T",
                        false,
                        Box::new(|this, w, cx| this.add_local_tab(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-new-window",
                        "New Window",
                        "Ctrl+Shift+N",
                        false,
                        Box::new(|_, w, cx| {
                            w.dispatch_action(Box::new(NewWindow), cx);
                        }),
                    ))
                    .child(sep())
                    .child(menu_item(
                        "menu-split-right",
                        "Split Vertically (Right)",
                        "Ctrl+Shift+D",
                        false,
                        Box::new(|this, w, cx| {
                            this.split_active_pane_local(SplitAxis::Vertical, w, cx);
                        }),
                    ))
                    .child(menu_item(
                        "menu-split-down",
                        "Split Horizontally (Down)",
                        "Ctrl+Shift+E",
                        false,
                        Box::new(|this, w, cx| {
                            this.split_active_pane_local(SplitAxis::Horizontal, w, cx);
                        }),
                    )),
                AppMenuSubmenu::Connections => panel
                    .child(menu_item(
                        "menu-conn-mgr",
                        "Connection Manager…",
                        "Ctrl+Shift+O",
                        false,
                        Box::new(|this, w, cx| this.open_connection_manager(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-quick-connect",
                        "Quick Connect SSH…",
                        "Ctrl+Shift+S",
                        false,
                        Box::new(|this, w, cx| this.open_quick_connect(None, w, cx)),
                    ))
                    .child(menu_item(
                        "menu-toggle-sidebar",
                        "Toggle Hosts Sidebar",
                        "Ctrl+B",
                        false,
                        Box::new(|this, w, cx| this.on_toggle_sidebar(&ToggleSidebar, w, cx)),
                    ))
                    .child(sep())
                    .child(menu_item(
                        "menu-sftp",
                        "SFTP File Browser…",
                        "Ctrl+Alt+F",
                        false,
                        Box::new(|this, w, cx| this.open_sftp(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-tools",
                        "Snippets & Port Forwards…",
                        "Ctrl+Shift+P",
                        false,
                        Box::new(|this, w, cx| this.open_tools(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-import-ssh",
                        "Import ~/.ssh/config",
                        "",
                        false,
                        Box::new(|this, w, cx| this.import_ssh_config(w, cx)),
                    )),
                AppMenuSubmenu::Terminal => panel
                    .child(menu_item(
                        "menu-find",
                        "Find in Terminal…",
                        "Ctrl+Shift+F",
                        false,
                        Box::new(|this, w, cx| this.on_find(&Find, w, cx)),
                    ))
                    .child(menu_item(
                        "menu-export-log",
                        "Export Scrollback Log…",
                        "Ctrl+Alt+E",
                        false,
                        Box::new(|this, w, cx| this.export_active_scrollback(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-equalize-splits",
                        "Equalize Split Panes",
                        "Ctrl+Alt+=",
                        false,
                        Box::new(|this, w, cx| this.equalize_active_splits(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-reopen-tab",
                        "Reopen Closed Tab",
                        "Ctrl+Alt+T",
                        false,
                        Box::new(|this, w, cx| this.reopen_closed_tab(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-reset-terminal",
                        "Reset Terminal State",
                        "Ctrl+Shift+R",
                        false,
                        Box::new(|this, w, cx| {
                            if let Some(view) = this.active_pane_view() {
                                view.update(cx, |v, cx| {
                                    v.reset_terminal_state(cx);
                                    v.focus(w, cx);
                                });
                            }
                        }),
                    )),
            };
            panel
        });

        div()
            .id("app-menu-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.app_menu_open = false;
                    this.app_menu_submenu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.app_menu_open = false;
                    this.app_menu_submenu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("app-menu-popup")
                    .absolute()
                    .top(px(top_offset))
                    .left(px(8.0))
                    .w(px(224.0))
                    .p(px(5.0))
                    .rounded(px(8.0))
                    .bg(bg)
                    .border_1()
                    .border_color(border)
                    .shadow_lg()
                    .font_family(self.ui_font_family.clone())
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(submenu_trigger("menu-cat-file", "File", AppMenuSubmenu::File))
                    .child(submenu_trigger(
                        "menu-cat-connections",
                        "Connections",
                        AppMenuSubmenu::Connections,
                    ))
                    .child(submenu_trigger(
                        "menu-cat-terminal",
                        "Terminal",
                        AppMenuSubmenu::Terminal,
                    ))
                    .child(sep())
                    .child(menu_item(
                        "menu-palette",
                        "Command Palette…",
                        "Ctrl+K",
                        true,
                        Box::new(|this, w, cx| this.open_command_palette(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-settings",
                        "Settings…",
                        "Ctrl+,",
                        true,
                        Box::new(|this, w, cx| this.open_settings(w, cx)),
                    ))
                    .child(menu_item(
                        "menu-updates",
                        "Check for Updates…",
                        "",
                        true,
                        Box::new(|this, w, cx| {
                            this.on_check_for_updates(&CheckForUpdates, w, cx);
                        }),
                    ))
                    .child(sep())
                    .child(menu_item(
                        "menu-quit",
                        "Quit Fjord",
                        "Alt+F4",
                        true,
                        Box::new(|this, w, cx| this.on_quit(&Quit, w, cx)),
                    )),
            )
            .when_some(submenu_panel, |root, sub| root.child(sub))
            .into_any_element()
    }

    pub(super) fn render_tab_bar(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let active_idx = self.active_tab;
        let tab_count = self.tabs.len();
        let active_zoomed = self
            .tabs
            .get(active_idx)
            .is_some_and(|t| t.zoomed_pane.is_some());
        let active_broadcast = self
            .tabs
            .get(active_idx)
            .is_some_and(|t| t.broadcast_input);

        let tab_items: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(idx, tab)| {
                let is_active = idx == active_idx;
                let is_settings = tab.is_settings();
                let is_sftp = tab.is_sftp();
                let is_connections = tab.is_connections();
                let is_special = tab.is_special();
                let (auto_title, is_exited, kind, any_busy) = if is_settings {
                    ("Settings".into(), false, SessionKind::Local, false)
                } else if is_connections {
                    ("Connections".into(), false, SessionKind::Local, false)
                } else if let Some(sftp) = &tab.sftp {
                    let sftp_ref = sftp.view.read(cx);
                    let active_xfers = sftp_ref.active_transfer_count();
                    let label = if active_xfers > 0 {
                        format!("SFTP · {} ({active_xfers})", sftp_ref.display_host())
                    } else {
                        format!("SFTP · {}", sftp_ref.display_host())
                    };
                    (
                        SharedString::from(label),
                        sftp_ref.has_error(),
                        SessionKind::Ssh,
                        sftp_ref.is_connecting() || active_xfers > 0,
                    )
                } else if let Some(view_entity) = tab.active_view() {
                    let view_ref = view_entity.read(cx);
                    let mut busy = false;
                    tab.for_each_view(&mut |v| {
                        if v.read(cx).is_busy() {
                            busy = true;
                        }
                    });
                    (
                        view_ref.default_tab_title(),
                        view_ref.is_exited(),
                        view_ref.kind(),
                        busy,
                    )
                } else {
                    ("Terminal".into(), false, SessionKind::Local, false)
                };
                let title: SharedString = tab
                    .custom_title
                    .clone()
                    .map(SharedString::from)
                    .unwrap_or(auto_title);
                let tab_id = tab.id;
                let tab_theme = theme.clone();
                let show_activity = self.config.highlight_tab_activity;
                let is_bell = !is_active && tab.has_bell;
                let cmd_finished = if !is_active && show_activity {
                    tab.finished_command
                } else {
                    None
                };
                let is_cmd_failed = cmd_finished.is_some_and(|c| c.is_some_and(|n| n != 0));
                let is_cmd_ok = cmd_finished.is_some() && !is_cmd_failed;
                let is_activity = !is_active && show_activity && tab.has_activity;
                let has_attention = is_bell || is_cmd_failed || is_cmd_ok || is_activity;
                let tab_progress = tab.progress;
                let dot_color = if is_settings || is_connections {
                    theme.accent
                } else if is_sftp && is_exited {
                    rgb(0xe06c75).into()
                } else if is_sftp {
                    theme.accent
                } else if is_exited {
                    theme.status_exited
                } else if is_bell {
                    rgb(0xf0a040).into()
                } else if is_cmd_failed {
                    rgb(0xe06c75).into()
                } else if is_cmd_ok || is_activity {
                    rgb(0x4ade80).into()
                } else if let Some(hex) = host_color_hex(tab.color_tag.as_deref()) {
                    rgb(hex).into()
                } else {
                    match kind {
                        SessionKind::Local => theme.status_active,
                        SessionKind::Ssh => theme.accent,
                    }
                };
                let progress_bar = match tab_progress {
                    ProgressState::None => None,
                    ProgressState::Normal(pct) => {
                        Some((pct.max(4) as f32 / 100.0, tab_theme.accent))
                    }
                    ProgressState::Error(pct) => {
                        Some((pct.max(10) as f32 / 100.0, rgb(0xe06c75).into()))
                    }
                    ProgressState::Indeterminate => Some((0.45, tab_theme.accent)),
                    ProgressState::Paused(pct) => {
                        Some((pct.max(4) as f32 / 100.0, rgb(0xf0a040).into()))
                    }
                };
                let tooltip_title = title.to_string();
                let tooltip_view = tab.active_view().cloned();
                let tooltip_status = {
                    let mut parts: Vec<String> = Vec::new();
                    if is_bell {
                        parts.push("Bell / Notification".to_string());
                    } else if let Some(code_opt) = cmd_finished {
                        match code_opt {
                            Some(0) | None => parts.push("Command succeeded".to_string()),
                            Some(code) => parts.push(format!("Command failed (exit {code})")),
                        }
                    } else if is_activity {
                        parts.push("New output".to_string());
                    }
                    (!parts.is_empty()).then(|| parts.join(" · "))
                };
                let tooltip_theme = tab_theme.clone();
                let tooltip_font = self.ui_font_family.clone();
                let pill_height = tab_theme
                    .tab_height
                    .min(tab_theme.titlebar_height - 8.0)
                    .clamp(22.0, 28.0);
                let active_bg = tab_theme.pill_tab_active_bg();
                let active_border = tab_theme.pill_tab_active_border();
                let show_inline_controls = is_active;
                let tab_shortcut_num: Option<usize> = if self.show_tab_numbers {
                    if idx < 8 {
                        Some(idx + 1)
                    } else if idx == tab_count.saturating_sub(1) && tab_count >= 9 {
                        Some(9)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let tab_drop_highlight = self.dock_drag.as_ref().is_some_and(|d| {
                    d.active && d.target == Some(DockDropTarget::TabPill { tab_id })
                });
                let is_being_dragged_tab = self.dock_drag.as_ref().is_some_and(|d| {
                    d.active
                        && matches!(
                            d.source,
                            DockDragSource::Tab { tab_id: src_id, .. } if src_id == tab_id
                        )
                });
                let tab_bounds_ref = Rc::clone(&self.tab_bounds);
                let drag_tab_label = title.clone();

                div()
                    .id(("tab", tab_id.as_u128() as usize))
                    .group("tab-item")
                    .relative()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .h(px(pill_height))
                    .min_w(px(92.0))
                    .max_w(px(230.0))
                    .pl(px(8.0))
                    .pr(px(7.0))
                    .rounded(px(7.0))
                    .border_1()
                    .cursor_pointer()
                    .when(is_being_dragged_tab, |s| s.opacity(0.55))
                    .when(tab_drop_highlight, |s| {
                        s.bg(tab_theme.accent.opacity(0.22))
                            .border_color(tab_theme.accent)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(!tab_drop_highlight && is_active, |s| {
                        s.bg(active_bg)
                            .border_color(active_border)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(!tab_drop_highlight && !is_active, |s| {
                        s.border_color(rgba(0x00000000))
                            .text_color(tab_theme.text_secondary)
                            .hover(|h| {
                                h.bg(tab_theme.tab_hover_bg)
                                    .text_color(tab_theme.text_primary)
                            })
                    })
                    .child(
                        canvas(
                            move |bounds, _, _| {
                                tab_bounds_ref.borrow_mut().insert(tab_id, bounds);
                            },
                            |_, _, _, _| {},
                        )
                        .absolute()
                        .inset_0()
                        .size_full(),
                    )
                    .tooltip(move |_window, cx| {
                        let title = tooltip_title.clone();
                        let cwd = tooltip_view
                            .as_ref()
                            .and_then(|v| {
                                let info = v.read(cx).pane_header_info();
                                info.subtitle
                                    .map(|s| format!("{} — {}", info.app_name, s))
                                    .or_else(|| Some(info.app_name.to_string()))
                            })
                            .filter(|detail| detail != &title);
                        let status = tooltip_status.clone();
                        let theme = tooltip_theme.clone();
                        let ui_font_family = tooltip_font.clone();
                        cx.new(move |_| TabTooltip {
                            title,
                            cwd,
                            status,
                            theme,
                            ui_font_family,
                        })
                        .into()
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                            this.tab_context_menu = None;
                            this.dock_drag = Some(DockDragState {
                                source: DockDragSource::Tab {
                                    tab_id,
                                    is_terminal: !is_special,
                                    label: drag_tab_label.clone(),
                                },
                                start_pos: event.position,
                                current_pos: event.position,
                                active: false,
                                target: None,
                            });
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                            this.app_menu_open = false;
                            this.app_menu_submenu = None;
                            this.dock_drag = None;
                            this.open_tab_context_menu(tab_id, event.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .when_some(progress_bar, |s, (fraction, color)| {
                        s.child(
                            div()
                                .absolute()
                                .bottom(px(0.0))
                                .left(px(4.0))
                                .w(relative(fraction))
                                .h(px(2.0))
                                .rounded(px(1.0))
                                .bg(color),
                        )
                    })
                    .child(
                        div()
                            .flex_none()
                            .w(px(15.0))
                            .h(px(15.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(if let Some(num) = tab_shortcut_num {
                                div()
                                    .w(px(15.0))
                                    .h(px(15.0))
                                    .rounded(px(4.0))
                                    .bg(if is_active {
                                        tab_theme.accent
                                    } else {
                                        tab_theme.badge_bg
                                    })
                                    .border_1()
                                    .border_color(if is_active {
                                        tab_theme.accent
                                    } else {
                                        tab_theme.chrome_border
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if is_active {
                                        tab_theme.accent_fg
                                    } else {
                                        tab_theme.text_primary
                                    })
                                    .child(num.to_string())
                                    .into_any_element()
                            } else if is_bell || is_cmd_failed || is_cmd_ok {
                                let (badge_text, badge_color) = if is_bell {
                                    ("!", rgb(0xf0a040))
                                } else if is_cmd_failed {
                                    ("!", rgb(0xe06c75))
                                } else {
                                    ("✓", rgb(0x4ade80))
                                };
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .bg(tab_theme.chrome_bg)
                                    .border_1()
                                    .border_color(badge_color)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(9.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(badge_color)
                                    .child(badge_text)
                                    .into_any_element()
                            } else if is_activity && !is_active {
                                let green: gpui::Hsla = rgb(0x4ade80).into();
                                div()
                                    .w(px(13.0))
                                    .h(px(13.0))
                                    .rounded_full()
                                    .bg(green.opacity(0.22))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        div()
                                            .w(px(7.0))
                                            .h(px(7.0))
                                            .rounded_full()
                                            .bg(green),
                                    )
                                    .into_any_element()
                            } else if any_busy
                                && !has_attention
                                && !is_exited
                                && !is_settings
                                && !is_connections
                            {
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .border_2()
                                    .border_color(rgb(0x60a5fa))
                                    .into_any_element()
                            } else {
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(dot_color)
                                    .when(!is_active, |d| d.opacity(0.5))
                                    .into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(12.0))
                            // Keep a uniform font weight across active and inactive tabs so
                            // switching tabs never shifts glyph widths or moves the `+` button.
                            .font_weight(FontWeight::MEDIUM)
                            .child(title),
                    )
                    .when(tab_count > 1 || is_special, |el| {
                        el.child(
                            div()
                                .id(("tab-close", tab_id.as_u128() as usize))
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_center()
                                .w(px(18.0))
                                .h(px(18.0))
                                .rounded(px(4.0))
                                .text_size(px(13.0))
                                .text_color(tab_theme.text_muted)
                                .when(!show_inline_controls, |d| {
                                    d.opacity(0.0).group_hover("tab-item", |g| g.opacity(1.0))
                                })
                                .hover(|h| {
                                    h.bg(tab_theme.button_hover_bg)
                                        .text_color(tab_theme.text_primary)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.dock_drag = None;
                                        this.close_tab_by_id(tab_id, window, cx);
                                    }),
                                )
                                .child("×"),
                        )
                    })
            })
            .collect();

        // Note: Do NOT attach `WindowControlArea::Drag` to the outer `#titlebar` container.
        // GPUI checks `window_control_hitboxes` in paint order (parent before children), so a
        // parent `Drag` hitbox masks child `Min`/`Max`/`Close` areas on Windows (`HTCAPTION`
        // swallows `HTMINBUTTON`/`HTMAXBUTTON`/`HTCLOSE`) and intercepts menu clicks.
        let sidebar_open = self.sidebar_open;
        let titlebar = div()
            .id("titlebar")
            .flex()
            .items_center()
            .w_full()
            .h(px(theme.titlebar_height))
            .bg(theme.chrome_bg)
            .border_b_1()
            .border_color(theme.chrome_border)
            .font_family(self.ui_font_family.clone())
            .when(cfg!(target_os = "macos"), |s| {
                let left_pad = if window.is_fullscreen() { 8.0 } else { 78.0 };
                s.child(div().flex_none().w(px(left_pad)).h_full())
            })
            .when(!cfg!(target_os = "macos"), |s| {
                let menu_open = self.app_menu_open;
                let dot_color = if menu_open {
                    theme.accent
                } else {
                    theme.text_primary
                };
                s.child(
                    div()
                        .id("app-menu-button")
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(3.0))
                        .ml(px(6.0))
                        .mr(px(4.0))
                        .w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(6.0))
                        .cursor_pointer()
                        .when(menu_open, |b| b.bg(theme.button_hover_bg))
                        .hover(|h| h.bg(theme.button_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.app_menu_open = !this.app_menu_open;
                                this.app_menu_submenu = None;
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color))
                        .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color))
                        .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color)),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .h_full()
                    .overflow_hidden()
                    .children(tab_items),
            )
            .child({
                let detach_highlight = self
                    .dock_drag
                    .as_ref()
                    .is_some_and(|d| d.active && d.target == Some(DockDropTarget::NewTab));
                div()
                    .id("new-tab-button")
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .ml(px(4.0))
                    .w(px(26.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(if detach_highlight {
                        theme.accent
                    } else {
                        rgba(0x00000000).into()
                    })
                    .when(detach_highlight, |d| d.bg(theme.accent.opacity(0.22)))
                    .text_size(px(15.0))
                    .text_color(if detach_highlight {
                        theme.accent
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .hover(|h| {
                        h.bg(theme.button_hover_bg)
                            .text_color(theme.text_primary)
                    })
                    .tooltip(action_tooltip(
                        "New Tab",
                        Some(if cfg!(target_os = "macos") {
                            "⌘T"
                        } else {
                            "Ctrl+Shift+T"
                        }),
                        theme.clone(),
                        self.ui_font_family.clone(),
                    ))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.add_local_tab(window, cx);
                    }))
                    .child("+")
            })
            .child(
                div()
                    .id("titlebar-drag-spacer")
                    .window_control_area(WindowControlArea::Drag)
                    .when(cfg!(target_os = "macos"), |el| {
                        el.on_mouse_down(MouseButton::Left, |event, window, cx| {
                            if event.click_count >= 2 {
                                window.titlebar_double_click();
                            } else {
                                window.start_window_move();
                            }
                            cx.stop_propagation();
                        })
                    })
                    .flex_1()
                    .h_full(),
            )
            .when_some(
                match &self.update_state {
                    UpdateState::Available { release, .. } => Some(release.display_version()),
                    _ => None,
                },
                |el, ver| {
                    el.child(
                        div()
                            .id("status-pill-update")
                            .flex_none()
                            .px(px(8.0))
                            .py(px(2.0))
                            .mr(px(8.0))
                            .rounded(px(5.0))
                            .bg(theme.accent)
                            .text_size(px(10.5))
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .hover(|h| h.opacity(0.9))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.open_settings_at(SettingsSection::Updates, window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(format!("Update {ver}")),
                    )
                },
            )
            .when(active_zoomed || active_broadcast, |el| {
                el.child(
                    div()
                        .flex_none()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .mr(px(8.0))
                        .when(active_zoomed, |row| {
                            row.child(
                                div()
                                    .id("status-pill-zoomed")
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .bg(theme.badge_bg)
                                    .border_1()
                                    .border_color(theme.accent)
                                    .text_size(px(10.0))
                                    .text_color(theme.accent)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, window, cx| {
                                            this.toggle_pane_zoom(window, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("ZOOMED"),
                            )
                        })
                        .when(active_broadcast, |row| {
                            row.child(
                                div()
                                    .id("status-pill-broadcast")
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .bg(rgb(0x4a2a0a))
                                    .border_1()
                                    .border_color(rgb(0xf0a040))
                                    .text_size(px(10.0))
                                    .text_color(rgb(0xffc069))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.toggle_broadcast_input(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if active_zoomed {
                                        "BROADCAST PAUSED"
                                    } else {
                                        "BROADCAST ALL"
                                    }),
                            )
                        }),
                )
            })
            .when(self.config.ui_layout.show_sidebar_button, |tb| {
                tb.child(
                    div()
                        .id("toggle-hosts-button")
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .h(px(24.0))
                        .px(px(9.0))
                        .mr(px(8.0))
                        .rounded(px(6.0))
                        .border_1()
                        .cursor_pointer()
                        .text_size(px(11.5))
                        .when(sidebar_open, |b| {
                            b.bg(theme.pill_tab_active_bg())
                                .border_color(theme.pill_tab_active_border())
                                .text_color(theme.text_primary)
                        })
                        .when(!sidebar_open, |b| {
                            b.bg(theme.chrome_bg)
                                .border_color(theme.tab_border)
                                .text_color(theme.text_secondary)
                                .hover(|h| {
                                    h.bg(theme.button_hover_bg)
                                        .text_color(theme.text_primary)
                                })
                        })
                        .tooltip(action_tooltip(
                            "Toggle Hosts Sidebar",
                            Some(if cfg!(target_os = "macos") {
                                "⌘B"
                            } else {
                                "Ctrl+Shift+B"
                            }),
                            theme.clone(),
                            self.ui_font_family.clone(),
                        ))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.on_toggle_sidebar(&ToggleSidebar, window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child("Hosts"),
                )
            });

        #[cfg(target_os = "windows")]
        let titlebar = titlebar.child(self.render_windows_controls(window));
        #[cfg(not(target_os = "windows"))]
        let _ = window;

        titlebar
    }

    /// Render a vertical tab rail on the left or right edge of the window when
    /// `ui_layout.tab_bar_position` is `"left"` or `"right"`.
    pub(super) fn render_vertical_tab_bar(
        &self,
        is_left: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.render_vertical_tab_bar_custom(is_left, None, None, None, window, cx)
    }

    pub(super) fn render_vertical_tab_bar_custom(
        &self,
        is_left: bool,
        width_override: Option<f32>,
        tab_height_override: Option<f32>,
        show_sidebar_override: Option<bool>,
        _window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let active_idx = self.active_tab;
        let sidebar_open = self.sidebar_open;
        let base_rail_w = width_override.unwrap_or(self.config.ui_layout.tab_rail_width_px);
        let rail_w = if self.config.ui_layout.compact_mode {
            (base_rail_w - 24.0).max(140.0)
        } else {
            base_rail_w
        };
        let row_height = tab_height_override
            .unwrap_or(self.config.ui_layout.tab_height_px)
            .clamp(22.0, 56.0);
        let effective_row_height = if self.config.ui_layout.compact_mode {
            (row_height - 4.0).max(22.0)
        } else {
            row_height
        };
        let show_sidebar_btn =
            show_sidebar_override.unwrap_or(self.config.ui_layout.show_sidebar_button);
        let top_pad = if cfg!(target_os = "macos") && is_left {
            38.0
        } else {
            10.0
        };

        let tab_rows: Vec<AnyElement> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(idx, tab)| {
                let is_active = idx == active_idx;
                let is_settings = tab.is_settings();
                let is_sftp = tab.is_sftp();
                let is_connections = tab.is_connections();
                let (auto_title, is_exited, kind) = if is_settings {
                    ("Settings".into(), false, SessionKind::Local)
                } else if is_connections {
                    ("Connections".into(), false, SessionKind::Local)
                } else if let Some(sftp) = &tab.sftp {
                    let s = sftp.view.read(cx);
                    (
                        SharedString::from(format!("SFTP · {}", s.display_host())),
                        s.has_error(),
                        SessionKind::Ssh,
                    )
                } else if let Some(view_entity) = tab.active_view() {
                    let v = view_entity.read(cx);
                    (v.default_tab_title(), v.is_exited(), v.kind())
                } else {
                    ("Terminal".into(), false, SessionKind::Local)
                };
                let title: SharedString = tab
                    .custom_title
                    .clone()
                    .map(SharedString::from)
                    .unwrap_or(auto_title);
                let tab_id = tab.id;
                let dot_color = if is_settings || is_connections || is_sftp {
                    theme.accent
                } else if is_exited {
                    theme.status_exited
                } else if let Some(hex) = host_color_hex(tab.color_tag.as_deref()) {
                    rgb(hex).into()
                } else {
                    match kind {
                        SessionKind::Local => theme.status_active,
                        SessionKind::Ssh => theme.accent,
                    }
                };
                let row_theme = theme.clone();
                div()
                    .id(("vtab", tab_id.as_u128() as usize))
                    .group("vtab-row")
                    .w_full()
                    .h(px(effective_row_height))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .flex()
                    .items_center()
                    .gap(px(7.0))
                    .cursor_pointer()
                    .border_1()
                    .when(is_active, |el| {
                        el.bg(row_theme.pill_tab_active_bg())
                            .border_color(row_theme.pill_tab_active_border())
                            .text_color(row_theme.text_primary)
                    })
                    .when(!is_active, |el| {
                        el.bg(gpui::transparent_black())
                            .border_color(gpui::transparent_black())
                            .text_color(row_theme.text_secondary)
                            .hover(|h| {
                                h.bg(row_theme.tab_hover_bg)
                                    .text_color(row_theme.text_primary)
                            })
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.select_tab(idx, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                            this.open_tab_context_menu(tab_id, event.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .bg(dot_color),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(12.0))
                            .child(title),
                    )
                    .child(
                        div()
                            .id(("vtab-close", tab_id.as_u128() as usize))
                            .flex_none()
                            .px(px(4.0))
                            .rounded(px(4.0))
                            .text_size(px(12.0))
                            .text_color(row_theme.text_muted)
                            .when(!is_active, |d| {
                                d.opacity(0.0).group_hover("vtab-row", |g| g.opacity(1.0))
                            })
                            .hover(|h| {
                                h.bg(row_theme.button_hover_bg)
                                    .text_color(row_theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.close_tab_by_id(tab_id, window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("×"),
                    )
                    .into_any_element()
            })
            .collect();

        div()
            .id("vertical-tab-bar")
            .flex_none()
            .w(px(rail_w))
            .h_full()
            .bg(theme.chrome_bg)
            .when(is_left, |d| d.border_r_1().border_color(theme.chrome_border))
            .when(!is_left, |d| {
                d.border_l_1().border_color(theme.chrome_border)
            })
            .font_family(self.ui_font_family.clone())
            .flex()
            .flex_col()
            .child(
                // Top drag region + quick header row (leaves room for macOS traffic lights when on left)
                div()
                    .w_full()
                    .pt(px(top_pad))
                    .pb(px(8.0))
                    .px(px(10.0))
                    .window_control_area(WindowControlArea::Drag)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_muted)
                            .child("TABS"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .id("vtab-new-btn")
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .text_size(px(13.0))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, window, cx| {
                                            this.add_local_tab(window, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+"),
                            )
                            .when(show_sidebar_btn, |row| {
                                row.child(
                                    div()
                                        .id("vtab-hosts-btn")
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(5.0))
                                        .border_1()
                                        .text_size(px(11.0))
                                        .cursor_pointer()
                                        .when(sidebar_open, |b| {
                                            b.bg(theme.pill_tab_active_bg())
                                                .border_color(theme.pill_tab_active_border())
                                                .text_color(theme.text_primary)
                                        })
                                        .when(!sidebar_open, |b| {
                                            b.bg(theme.chrome_bg)
                                                .border_color(theme.tab_border)
                                                .text_color(theme.text_secondary)
                                                .hover(|h| {
                                                    h.bg(theme.button_hover_bg)
                                                        .text_color(theme.text_primary)
                                                })
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.on_toggle_sidebar(&ToggleSidebar, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Hosts"),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .id("vertical-tab-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
                    .px(px(8.0))
                    .pb(px(10.0))
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .children(tab_rows),
            )
            .into_any_element()
    }
}
