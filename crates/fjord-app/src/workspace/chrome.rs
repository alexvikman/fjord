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
    pub(super) fn open_native_app_menu(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        use crate::native_menu::{self, NativeMenuItem};

        if !native_menu::is_supported() {
            return false;
        }
        let items = vec![
            NativeMenuItem::submenu(
                "File",
                vec![
                    NativeMenuItem::action(1, "New Local Tab\tCtrl+Shift+T"),
                    NativeMenuItem::action(2, "New Window\tCtrl+Shift+N"),
                    NativeMenuItem::Separator,
                    NativeMenuItem::action(3, "Split Vertically (Right)\tCtrl+Shift+D"),
                    NativeMenuItem::action(4, "Split Horizontally (Down)\tCtrl+Shift+E"),
                ],
            ),
            NativeMenuItem::submenu(
                "Connections",
                vec![
                    NativeMenuItem::action(10, "Connection Manager…\tCtrl+Shift+O"),
                    NativeMenuItem::action(11, "Quick Connect SSH…\tCtrl+Shift+S"),
                    NativeMenuItem::action(12, "Toggle Hosts Sidebar\tCtrl+Shift+B"),
                    NativeMenuItem::Separator,
                    NativeMenuItem::action(13, "SFTP File Browser…\tCtrl+Alt+F"),
                    NativeMenuItem::action(14, "Snippets & Port Forwards…\tCtrl+Shift+P"),
                    NativeMenuItem::action(15, "Import ~/.ssh/config"),
                ],
            ),
            NativeMenuItem::submenu(
                "Terminal",
                vec![
                    NativeMenuItem::action(20, "Find in Terminal…\tCtrl+Shift+F"),
                    NativeMenuItem::action(21, "Export Scrollback Log…\tCtrl+Alt+E"),
                    NativeMenuItem::action(22, "Equalize Split Panes\tCtrl+Alt+="),
                    NativeMenuItem::action(23, "Reopen Closed Tab\tCtrl+Alt+T"),
                    NativeMenuItem::action(24, "Reset Terminal State\tCtrl+Shift+R"),
                ],
            ),
            NativeMenuItem::Separator,
            NativeMenuItem::action(30, "Command Palette…\tCtrl+Shift+K"),
            NativeMenuItem::action(31, "Settings…\tCtrl+,"),
            NativeMenuItem::action(32, "Check for Updates…"),
            NativeMenuItem::Separator,
            NativeMenuItem::action(33, "Quit Fjord\tAlt+F4"),
        ];
        let pos = gpui::point(px(8.0), px(self.theme.titlebar_height + 2.0));
        let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        else {
            return false;
        };
        self.app_menu_open = false;
        self.app_menu_submenu = None;
        self._tab_menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
            let Some(choice) = menu_task.await else {
                return;
            };
            let _ = cx.update(|window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| match choice {
                        1 => this.add_local_tab(window, cx),
                        2 => window.dispatch_action(Box::new(NewWindow), cx),
                        3 => this.split_active_pane_local(SplitAxis::Vertical, window, cx),
                        4 => this.split_active_pane_local(SplitAxis::Horizontal, window, cx),
                        10 => this.open_connection_manager(window, cx),
                        11 => this.open_quick_connect(None, window, cx),
                        12 => this.on_toggle_sidebar(&ToggleSidebar, window, cx),
                        13 => this.open_sftp(window, cx),
                        14 => this.open_tools(window, cx),
                        15 => this.import_ssh_config(window, cx),
                        20 => this.on_find(&Find, window, cx),
                        21 => this.export_active_scrollback(window, cx),
                        22 => this.equalize_active_splits(window, cx),
                        23 => this.reopen_closed_tab(window, cx),
                        24 => {
                            if let Some(view) = this.active_pane_view() {
                                view.update(cx, |v, cx| {
                                    v.reset_terminal_state(cx);
                                    v.focus(window, cx);
                                });
                            }
                        }
                        30 => this.open_command_palette(window, cx),
                        31 => this.open_settings(window, cx),
                        32 => this.on_check_for_updates(&CheckForUpdates, window, cx),
                        33 => this.on_quit(&Quit, window, cx),
                        _ => {}
                    });
                }
            });
        }));
        true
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
                        "Ctrl+Shift+B",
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
                        "Ctrl+Shift+K",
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
        fn ssh_link_glyph(color: gpui::Hsla) -> AnyElement {
            canvas(
                move |_bounds, _window, _cx| {},
                move |bounds: Bounds<Pixels>, _, window, _cx| {
                    let x0 = f32::from(bounds.origin.x);
                    let y0 = f32::from(bounds.origin.y);
                    let mut pb = PathBuilder::stroke(px(1.25));
                    // Diagonal bidirectional link / remote arrows inside 11x11 box
                    pb.move_to(point(px(x0 + 2.0), px(y0 + 9.0)));
                    pb.line_to(point(px(x0 + 9.0), px(y0 + 2.0)));
                    // Top-right arrowhead
                    pb.move_to(point(px(x0 + 5.2), px(y0 + 2.0)));
                    pb.line_to(point(px(x0 + 9.0), px(y0 + 2.0)));
                    pb.line_to(point(px(x0 + 9.0), px(y0 + 5.8)));
                    // Bottom-left arrowhead
                    pb.move_to(point(px(x0 + 5.8), px(y0 + 9.0)));
                    pb.line_to(point(px(x0 + 2.0), px(y0 + 9.0)));
                    pb.line_to(point(px(x0 + 2.0), px(y0 + 5.2)));
                    if let Ok(path) = pb.build() {
                        window.paint_path(path, color);
                    }
                },
            )
            .flex_none()
            .w(px(11.0))
            .h(px(11.0))
            .into_any_element()
        }

        let theme = self.theme.clone();
        let full_width_tabs = self.config.full_width_tabs;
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
                let host_accent: Option<gpui::Hsla> =
                    host_color_hex(tab.color_tag.as_deref()).map(|hex| rgb(hex).into());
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
                let pill_height = tab_theme
                    .tab_height
                    .min(tab_theme.titlebar_height - 8.0)
                    .clamp(22.0, 28.0);
                let active_bg = tab_theme.pill_tab_active_bg();
                let active_border = tab_theme.pill_tab_active_border();
                let full_active_bg = if is_special {
                    tab_theme.modal_sidebar_bg()
                } else {
                    tab_theme.terminal_bg
                };
                let shortcut_num: Option<usize> = if idx < 8 {
                    Some(idx + 1)
                } else if idx == tab_count.saturating_sub(1) && tab_count >= 9 {
                    Some(9)
                } else {
                    None
                };
                let shortcut_highlighted = self.show_tab_numbers;
                let single_tab_window_drag = tab_count == 1 && !is_special;
                let show_close = (tab_count > 1 || is_special)
                    && !(shortcut_highlighted && (!full_width_tabs || !cfg!(target_os = "macos")));

                let shortcut_label: Option<AnyElement> =
                    if full_width_tabs || shortcut_highlighted {
                        shortcut_num.map(|num| {
                            let label = if cfg!(target_os = "macos") {
                                format!("⌘{num}")
                            } else {
                                format!("Alt+{num}")
                            };
                            div()
                                .absolute()
                                .right(px(if full_width_tabs { 10.0 } else { 7.0 }))
                                .text_size(px(11.0))
                                .font_weight(if shortcut_highlighted {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(if shortcut_highlighted {
                                    tab_theme.text_primary
                                } else {
                                    tab_theme.text_muted
                                })
                                .when(!shortcut_highlighted, |el| el.opacity(0.65))
                                .when(
                                    full_width_tabs
                                        && !cfg!(target_os = "macos")
                                        && show_close
                                        && !shortcut_highlighted,
                                    |el| el.group_hover("tab-item", |g| g.opacity(0.0)),
                                )
                                .child(label)
                                .into_any_element()
                        })
                    } else {
                        None
                    };

                // Semantic tab indicator: idle local tabs intentionally render NO dot at all so
                // background activity, running commands, failures, and remote SSH sessions stand
                // out unambiguously.
                let indicator: Option<AnyElement> = if is_bell {
                    let amber: gpui::Hsla = rgb(0xf59e0b).into();
                    Some(
                        div()
                            .flex_none()
                            .w(px(12.0))
                            .h(px(12.0))
                            .rounded_full()
                            .bg(amber.opacity(0.24))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(amber))
                            .into_any_element(),
                    )
                } else if is_cmd_failed {
                    let red = rgb(0xf87171);
                    Some(
                        div()
                            .flex_none()
                            .w(px(14.0))
                            .h(px(14.0))
                            .rounded(px(3.5))
                            .border_1()
                            .border_color(red)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(9.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(red)
                            .child("!")
                            .into_any_element(),
                    )
                } else if is_cmd_ok {
                    Some(
                        div()
                            .flex_none()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0x34d399))
                            .child("✓")
                            .into_any_element(),
                    )
                } else if is_activity && !is_active {
                    let blue: gpui::Hsla = rgb(0x60a5fa).into();
                    Some(
                        div()
                            .flex_none()
                            .w(px(12.0))
                            .h(px(12.0))
                            .rounded_full()
                            .bg(blue.opacity(0.24))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(blue))
                            .into_any_element(),
                    )
                } else if any_busy
                    && !has_attention
                    && !is_exited
                    && !is_settings
                    && !is_connections
                {
                    Some(
                        div()
                            .flex_none()
                            .w(px(9.0))
                            .h(px(9.0))
                            .rounded_full()
                            .border_2()
                            .border_color(rgb(0x60a5fa))
                            .into_any_element(),
                    )
                } else if is_exited {
                    let color: gpui::Hsla = if is_sftp {
                        rgb(0xf87171).into()
                    } else {
                        tab_theme.status_exited
                    };
                    Some(
                        div()
                            .flex_none()
                            .text_size(px(11.0))
                            .text_color(color)
                            .child("⊘")
                            .into_any_element(),
                    )
                } else if kind == SessionKind::Ssh || is_sftp {
                    let tint = host_accent.unwrap_or(tab_theme.accent);
                    Some(ssh_link_glyph(if is_active {
                        tint
                    } else {
                        tint.opacity(0.82)
                    }))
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

                let close_btn = show_close.then(|| {
                    let btn = div()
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
                        .child("×");

                    if full_width_tabs {
                        btn.absolute()
                            .when(cfg!(target_os = "macos"), |b| b.left(px(7.0)))
                            .when(!cfg!(target_os = "macos"), |b| b.right(px(7.0)))
                            .opacity(0.0)
                            .group_hover("tab-item", |g| g.opacity(1.0))
                    } else {
                        btn.when(!is_active, |d| {
                            d.opacity(0.0).group_hover("tab-item", |g| g.opacity(1.0))
                        })
                    }
                });

                let inactive_text_color = if is_bell {
                    rgb(0xfcd34d).into()
                } else if is_activity {
                    tab_theme.text_primary
                } else {
                    tab_theme.text_secondary
                };

                let base = div()
                    .id(("tab", tab_id.as_u128() as usize))
                    .group("tab-item")
                    .relative()
                    .flex()
                    .items_center()
                    .when(single_tab_window_drag, |s| {
                        s.window_control_area(WindowControlArea::Drag)
                            .cursor_default()
                    })
                    .when(!single_tab_window_drag, |s| s.cursor_pointer())
                    .when(is_being_dragged_tab, |s| s.opacity(0.55));

                let styled = if full_width_tabs {
                    base.flex_1()
                        .min_w(px(64.0))
                        .h_full()
                        .justify_center()
                        .px(px(if cfg!(target_os = "macos") { 28.0 } else { 40.0 }))
                        .border_r_1()
                        .when(idx == 0, |s| s.border_l_1())
                        .border_color(if tab_drop_highlight {
                            tab_theme.accent
                        } else {
                            tab_theme.chrome_border
                        })
                        .when(!is_active, |s| {
                            // Paint the 1px bottom hairline as an overlay rather than a layout
                            // border so active and inactive tabs have identical inner heights and
                            // titles never shift vertically by 1px when switching tabs.
                            s.child(
                                div()
                                    .absolute()
                                    .bottom_0()
                                    .left_0()
                                    .right_0()
                                    .h(px(1.0))
                                    .bg(if tab_drop_highlight {
                                        tab_theme.accent
                                    } else {
                                        tab_theme.chrome_border
                                    }),
                            )
                        })
                        .when(tab_drop_highlight, |s| {
                            s.bg(tab_theme.accent.opacity(0.22))
                                .text_color(tab_theme.text_primary)
                        })
                        .when(!tab_drop_highlight && is_active, |s| {
                            s.bg(full_active_bg).text_color(tab_theme.text_primary)
                        })
                        .when(!tab_drop_highlight && !is_active, |s| {
                            s.text_color(inactive_text_color).hover(|h| {
                                h.bg(tab_theme.tab_hover_bg)
                                    .text_color(tab_theme.text_primary)
                            })
                        })
                } else {
                    base.gap(px(6.0))
                        .h(px(pill_height))
                        .min_w(px(92.0))
                        .max_w(px(230.0))
                        .pl(px(9.0))
                        .pr(px(7.0))
                        .rounded(px(7.0))
                        .border_1()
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
                                .text_color(inactive_text_color)
                                .hover(|h| {
                                    h.bg(tab_theme.tab_hover_bg)
                                        .text_color(tab_theme.text_primary)
                                })
                        })
                };

                let tab_el = styled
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
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                            this.clear_tab_hover_tooltip(cx);
                            this.tab_context_menu = None;
                            if single_tab_window_drag {
                                this.dock_drag = None;
                                #[cfg(target_os = "macos")]
                                {
                                    if event.click_count >= 2 {
                                        window.titlebar_double_click();
                                    } else {
                                        window.start_window_move();
                                    }
                                    cx.stop_propagation();
                                }
                                #[cfg(not(target_os = "macos"))]
                                {
                                    let _ = window;
                                }
                                return;
                            }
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
                            this.clear_tab_hover_tooltip(cx);
                            this.app_menu_open = false;
                            this.app_menu_submenu = None;
                            this.dock_drag = None;
                            this.open_tab_context_menu(tab_id, event.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .when_some(host_accent, |s, accent| {
                        let bar_color = if is_active {
                            accent.opacity(0.95)
                        } else {
                            accent.opacity(0.55)
                        };
                        if full_width_tabs {
                            s.child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .right_0()
                                    .h(px(2.0))
                                    .bg(bar_color),
                            )
                        } else {
                            s.child(
                                div()
                                    .absolute()
                                    .bottom_0()
                                    .left(px(10.0))
                                    .right(px(10.0))
                                    .h(px(2.0))
                                    .rounded(px(1.0))
                                    .bg(bar_color),
                            )
                        }
                    })
                    .when_some(progress_bar, |s, (fraction, color)| {
                        s.child(
                            div()
                                .absolute()
                                .bottom(px(0.0))
                                .left(if full_width_tabs { px(0.0) } else { px(4.0) })
                                .w(relative(fraction))
                                .h(px(2.0))
                                .rounded(px(1.0))
                                .bg(color),
                        )
                    });

                if full_width_tabs {
                    tab_el
                        .when_some(close_btn, |el, btn| el.child(btn))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .gap(px(6.0))
                                .min_w_0()
                                .max_w_full()
                                .overflow_hidden()
                                .when_some(indicator, |row, ind| row.child(ind))
                                .child(
                                    div()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(title),
                                ),
                        )
                        .when_some(shortcut_label, |el, label| el.child(label))
                } else {
                    tab_el
                        .when_some(indicator, |row, ind| row.child(ind))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_size(px(12.0))
                                // Keep a uniform font weight across active and inactive tabs so
                                // switching tabs never shifts glyph widths or moves the `+` button.
                                .font_weight(FontWeight::MEDIUM)
                                .child(title),
                        )
                        .when_some(close_btn, |el, btn| el.child(btn))
                        .when_some(shortcut_label, |el, label| el.child(label))
                }
            })
            .collect();

        // Note: Do NOT attach `WindowControlArea::Drag` to the outer `#titlebar` container.
        // GPUI checks `window_control_hitboxes` in paint order (parent before children), so a
        // parent `Drag` hitbox masks child `Min`/`Max`/`Close` areas on Windows (`HTCAPTION`
        // swallows `HTMINBUTTON`/`HTMAXBUTTON`/`HTCLOSE`) and intercepts menu clicks.
        let detach_highlight = self
            .dock_drag
            .as_ref()
            .is_some_and(|d| d.active && d.target == Some(DockDropTarget::NewTab));
        let new_tab_btn = {
            let base = div()
                .id("new-tab-button")
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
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
                .tooltip_show_delay(Duration::from_millis(850))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.add_local_tab(window, cx);
                }))
                .child("+");

            if full_width_tabs {
                base.w(px(34.0))
                    .h_full()
                    .border_b_1()
                    .border_color(if detach_highlight {
                        theme.accent
                    } else {
                        theme.chrome_border
                    })
                    .when(detach_highlight, |d| d.bg(theme.accent.opacity(0.22)))
            } else {
                base.ml(px(4.0))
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
            }
        };

        let titlebar = div()
            .id("titlebar")
            .flex()
            .items_center()
            .w_full()
            .h(px(theme.titlebar_height))
            .bg(theme.chrome_bg)
            .when(!full_width_tabs, |s| {
                s.border_b_1().border_color(theme.chrome_border)
            })
            .font_family(self.ui_font_family.clone())
            .when(cfg!(target_os = "macos"), |s| {
                let left_pad = if window.is_fullscreen() { 8.0 } else { 78.0 };
                s.child(
                    div()
                        .id("macos-traffic-lights-drag")
                        .window_control_area(WindowControlArea::Drag)
                        .on_mouse_down(MouseButton::Left, |event, window, cx| {
                            if event.click_count >= 2 {
                                window.titlebar_double_click();
                            } else {
                                window.start_window_move();
                            }
                            cx.stop_propagation();
                        })
                        .flex_none()
                        .w(px(left_pad))
                        .h_full()
                        .when(full_width_tabs, |el| {
                            el.border_b_1().border_color(theme.chrome_border)
                        }),
                )
            })
            .when(!cfg!(target_os = "macos"), |s| {
                let menu_open = self.app_menu_open;
                let dot_color = if menu_open {
                    theme.accent
                } else {
                    theme.text_primary
                };
                let btn = div()
                    .id("app-menu-button")
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(3.0))
                    .cursor_pointer()
                    .when(menu_open, |b| b.bg(theme.button_hover_bg))
                    .hover(|h| h.bg(theme.button_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            if !this.open_native_app_menu(window, cx) {
                                this.app_menu_open = !this.app_menu_open;
                                this.app_menu_submenu = None;
                            }
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color))
                    .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color))
                    .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(dot_color));

                s.child(if full_width_tabs {
                    btn.w(px(38.0))
                        .h_full()
                        .border_b_1()
                        .border_color(theme.chrome_border)
                } else {
                    btn.ml(px(6.0))
                        .mr(px(4.0))
                        .w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(6.0))
                })
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .h_full()
                    .min_w_0()
                    .overflow_hidden()
                    .when(full_width_tabs, |row| row.flex_1())
                    .when(!full_width_tabs, |row| row.gap(px(4.0)))
                    .children(tab_items),
            )
            .child(new_tab_btn)
            .when(!full_width_tabs || cfg!(target_os = "windows"), |bar| {
                bar.child(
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
                        .when(full_width_tabs, |el| {
                            el.flex_none()
                                .w(px(24.0))
                                .border_b_1()
                                .border_color(theme.chrome_border)
                        })
                        .when(!full_width_tabs, |el| el.flex_1())
                        .h_full(),
                )
            })
            .when_some(
                match &self.update_state {
                    UpdateState::Available { release, .. } => Some(release.display_version()),
                    _ => None,
                },
                |el, ver| {
                    el.child(
                        div()
                            .flex_none()
                            .h_full()
                            .flex()
                            .items_center()
                            .pr(px(6.0))
                            .when(full_width_tabs, |c| {
                                c.border_b_1().border_color(theme.chrome_border)
                            })
                            .child(
                                div()
                                    .id("status-pill-update")
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .bg(theme.accent)
                                    .text_size(px(10.5))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .hover(|h| h.opacity(0.9))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, window, cx| {
                                            this.open_settings_at(
                                                SettingsSection::Updates,
                                                window,
                                                cx,
                                            );
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(format!("Update {ver}")),
                            ),
                    )
                },
            )
            .when(active_zoomed || active_broadcast, |el| {
                el.child(
                    div()
                        .flex_none()
                        .h_full()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .pr(px(8.0))
                        .when(full_width_tabs, |c| {
                            c.border_b_1().border_color(theme.chrome_border)
                        })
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
            .when(self.config.mcp_enabled, |bar| {
                let active_pane_id = self
                    .tabs
                    .get(self.active_tab)
                    .filter(|t| !t.is_special() && t.root.is_some())
                    .map(|t| t.active_pane);
                let active_shared = active_pane_id
                    .and_then(|id| global_broker().shared_session_info(id))
                    .is_some();
                bar.child(
                    div()
                        .flex_none()
                        .h_full()
                        .flex()
                        .items_center()
                        .pr(px(8.0))
                        .when(full_width_tabs, |c| {
                            c.border_b_1().border_color(theme.chrome_border)
                        })
                        .child(
                            div()
                                .id("toggle-mcp-share-button")
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(24.0))
                                .px(px(9.0))
                                .rounded(px(6.0))
                                .border_1()
                                .cursor_pointer()
                                .text_size(px(11.5))
                                .when(active_shared, |b| {
                                    b.bg(theme.accent)
                                        .border_color(theme.accent)
                                        .text_color(theme.accent_fg)
                                })
                                .when(!active_shared, |b| {
                                    b.bg(theme.chrome_bg)
                                        .border_color(theme.tab_border)
                                        .text_color(theme.text_secondary)
                                        .hover(|h| {
                                            h.bg(theme.button_hover_bg)
                                                .text_color(theme.text_primary)
                                        })
                                })
                                .tooltip(action_tooltip(
                                    if active_shared {
                                        "Revoke MCP Access for Active Pane"
                                    } else {
                                        "Share Active Pane with MCP"
                                    },
                                    Option::<&str>::None,
                                    theme.clone(),
                                    self.ui_font_family.clone(),
                                ))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        if let Some(pane_id) = active_pane_id {
                                            this.toggle_share_pane_with_mcp(pane_id, window, cx);
                                        } else {
                                            this.open_mcp_activity_log(window, cx);
                                        }
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(if active_shared {
                                    "MCP Shared"
                                } else {
                                    "Share MCP"
                                }),
                        ),
                )
            });

        #[cfg(target_os = "windows")]
        let titlebar = titlebar.child(
            div()
                .flex_none()
                .h_full()
                .when(full_width_tabs, |c| {
                    c.border_b_1().border_color(theme.chrome_border)
                })
                .child(self.render_windows_controls(window)),
        );
        #[cfg(not(target_os = "windows"))]
        let _ = window;

        titlebar
    }

    pub(super) fn clear_tab_hover_tooltip(&mut self, cx: &mut Context<Self>) {
        self.tab_hover_candidate = None;
        self._tab_tooltip_task = None;
        if self.tab_hover_tooltip.take().is_some() {
            cx.notify();
        }
    }

    /// Native-style dwell tooltip controller for titlebar tabs:
    /// - Only opens after the pointer rests still on a tab for `TAB_TOOLTIP_DWELL` (900 ms)
    /// - Sweeping across tabs resets the timer so moving the mouse never flashes popups
    /// - Dismisses immediately when the pointer moves away, leaves the tab bar, or any menu/drag opens
    pub(super) fn update_tab_hover_tooltip(
        &mut self,
        pos: gpui::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if f32::from(pos.y) > self.theme.titlebar_height + 2.0
            || !window.is_window_active()
            || self.dock_drag.is_some()
            || self.split_drag.is_some()
            || self.tab_context_menu.is_some()
            || self.app_menu_open
            || self.has_any_modal()
        {
            self.clear_tab_hover_tooltip(cx);
            return;
        }

        let hovered_tab = {
            let bounds_map = self.tab_bounds.borrow();
            self.tabs.iter().find_map(|t| {
                let b = bounds_map.get(&t.id)?;
                let in_x = pos.x >= b.origin.x && pos.x <= b.origin.x + b.size.width;
                let in_y = pos.y >= b.origin.y && pos.y <= b.origin.y + b.size.height;
                (in_x && in_y).then_some(t.id)
            })
        };

        let Some(tab_id) = hovered_tab else {
            self.clear_tab_hover_tooltip(cx);
            return;
        };

        let moved_sq = |a: gpui::Point<Pixels>, b: gpui::Point<Pixels>| {
            let dx = f32::from(a.x) - f32::from(b.x);
            let dy = f32::from(a.y) - f32::from(b.y);
            dx * dx + dy * dy
        };

        if let Some((vis_id, vis_pos)) = self.tab_hover_tooltip {
            if vis_id == tab_id && moved_sq(vis_pos, pos) <= 100.0 {
                return;
            }
            self.tab_hover_tooltip = None;
            cx.notify();
        }

        if let Some((cand_id, cand_pos)) = self.tab_hover_candidate
            && cand_id == tab_id
            && moved_sq(cand_pos, pos) <= 16.0
        {
            return;
        }

        self.tab_hover_candidate = Some((tab_id, pos));
        self._tab_tooltip_task = Some(cx.spawn_in(window, async move |weak, cx| {
            cx.background_executor().timer(TAB_TOOLTIP_DWELL).await;
            let _ = cx.update(|window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        let still_same = this
                            .tab_hover_candidate
                            .is_some_and(|(id, p)| id == tab_id && p == pos);
                        if still_same
                            && window.is_window_active()
                            && this.dock_drag.is_none()
                            && this.split_drag.is_none()
                            && this.tab_context_menu.is_none()
                            && !this.app_menu_open
                            && !this.has_any_modal()
                        {
                            this.tab_hover_tooltip = Some((tab_id, pos));
                            cx.notify();
                        }
                    });
                }
            });
        }));
    }

    pub(super) fn render_tab_hover_tooltip(
        &self,
        window: &Window,
        cx: &App,
    ) -> Option<AnyElement> {
        let (tab_id, anchor_pos) = self.tab_hover_tooltip?;
        let tab_idx = self.tabs.iter().position(|t| t.id == tab_id)?;
        let tab = &self.tabs[tab_idx];
        let is_active = tab_idx == self.active_tab;

        let (title, detail, command_line) = if tab.is_settings() {
            ("Settings".to_string(), None, None)
        } else if tab.is_connections() {
            ("Connections".to_string(), None, None)
        } else if let Some(sftp) = &tab.sftp {
            let s = sftp.view.read(cx);
            (
                format!("SFTP · {}", s.display_host()),
                Some(if s.has_error() {
                    "Disconnected".to_string()
                } else {
                    "Connected".to_string()
                }),
                None,
            )
        } else {
            let view = tab.active_view()?;
            let v = view.read(cx);
            let title = tab
                .custom_title
                .clone()
                .unwrap_or_else(|| v.default_tab_title().to_string());
            let info = v.pane_header_info();
            let detail = match info.subtitle {
                Some(sub) if !sub.is_empty() && sub.as_ref() != title.as_str() => {
                    Some(format!("{} · {}", info.app_name, sub))
                }
                _ if info.app_name.as_ref() != title.as_str() => Some(info.app_name.to_string()),
                _ => None,
            };
            let kind_line = match v.kind() {
                SessionKind::Ssh => Some("Session: SSH".to_string()),
                SessionKind::Local => None,
            };
            (title, detail, kind_line)
        };

        let status = if !is_active {
            if tab.has_bell {
                Some(("Bell / Notification".to_string(), gpui::Hsla::from(rgb(0xf59e0b))))
            } else if let Some(code_opt) = tab.finished_command {
                match code_opt {
                    Some(0) | None => Some(("Command succeeded".to_string(), gpui::Hsla::from(rgb(0x34d399)))),
                    Some(code) => Some((
                        format!("Command failed (exit {code})"),
                        gpui::Hsla::from(rgb(0xf87171)),
                    )),
                }
            } else if self.config.highlight_tab_activity && tab.has_activity {
                Some(("New output".to_string(), gpui::Hsla::from(rgb(0x60a5fa))))
            } else {
                None
            }
        } else {
            None
        };

        let theme = &self.theme;
        let dark = theme.is_ui_dark();
        let surface: gpui::Hsla = if dark {
            rgb(0x22242a).into()
        } else {
            rgb(0xffffff).into()
        };
        let border: gpui::Hsla = if dark {
            rgba(0xffffff26).into()
        } else {
            rgba(0x0000001e).into()
        };

        let vp = window.viewport_size();
        let max_left = (f32::from(vp.width) - 260.0).max(8.0);
        let left = (f32::from(anchor_pos.x) - 16.0).clamp(8.0, max_left);
        let top = theme.titlebar_height + 6.0;

        Some(
            div()
                .id("tab-hover-tooltip")
                .absolute()
                .left(px(left))
                .top(px(top))
                .max_w(px(360.0))
                .px(px(10.0))
                .py(px(7.0))
                .rounded(px(7.0))
                .bg(surface)
                .border_1()
                .border_color(border)
                .shadow_lg()
                .font_family(self.ui_font_family.clone())
                .flex()
                .flex_col()
                .gap(px(2.5))
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(title),
                )
                .when_some(detail, |el, d| {
                    el.child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_secondary)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(d),
                    )
                })
                .when_some(command_line, |el, line| {
                    el.child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(line),
                    )
                })
                .when_some(status, |el, (msg, color)| {
                    el.child(
                        div()
                            .pt(px(2.0))
                            .text_size(px(10.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(color)
                            .child(msg),
                    )
                })
                .into_any_element(),
        )
    }

}
