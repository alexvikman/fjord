//! Top-level Fjord window workspace: integrated titlebar, tab strip, and active terminal.

use fjord_ssh::ssh::{SshAuth, SshConfig};
use fjord_vault::HostProfile;
use gpui::{
    App, Context, Entity, SharedString, Subscription, Window, WindowControlArea, div, prelude::*,
    px,
};
use tracing::error;
use uuid::Uuid;

use crate::actions::{
    CloseTab, NewTab, NextTab, PrevTab, QuickConnect, SelectTab1, SelectTab2, SelectTab3,
    SelectTab4, SelectTab5, SelectTab6, SelectTab7, SelectTab8, SelectTab9, ToggleSidebar, ZoomIn,
    ZoomOut, ZoomReset,
};
use crate::quick_connect::{QuickConnectEvent, QuickConnectModal};
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::terminal_view::{SessionKind, TerminalView, TerminalViewEvent};
use crate::theme::{Theme, resolve_mono_font_family, resolve_ui_font_family};

const DEFAULT_FONT_SIZE: f32 = 13.5;
const MIN_FONT_SIZE: f32 = 9.0;
const MAX_FONT_SIZE: f32 = 28.0;
const TITLEBAR_HEIGHT: f32 = 38.0;

struct Tab {
    id: Uuid,
    view: Entity<TerminalView>,
    _subscription: Subscription,
}

struct ActiveModal {
    view: Entity<QuickConnectModal>,
    _subscription: Subscription,
}

/// Main window view hosting the tab bar, collapsible vault sidebar, active terminal, and overlays.
pub struct Workspace {
    theme: Theme,
    mono_font_family: SharedString,
    ui_font_family: SharedString,
    font_size: f32,
    tabs: Vec<Tab>,
    active_tab: usize,
    sidebar: Entity<VaultSidebar>,
    _sidebar_subscription: Subscription,
    sidebar_open: bool,
    quick_connect: Option<ActiveModal>,
}

impl Workspace {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let theme = Theme::default();
        let mono_font_family: SharedString = resolve_mono_font_family(window).into();
        let ui_font_family: SharedString = resolve_ui_font_family().into();

        let sidebar_theme = theme.clone();
        let sidebar_font = ui_font_family.clone();
        let sidebar = cx.new(|cx| VaultSidebar::new(sidebar_theme, sidebar_font, cx));
        let sidebar_subscription = cx.subscribe_in(
            &sidebar,
            window,
            |this, _, event: &SidebarEvent, window, cx| match event {
                SidebarEvent::ConnectHost(profile) => {
                    this.connect_saved_host(profile, window, cx);
                }
                SidebarEvent::RunSnippet(snippet) => {
                    if let Some(tab) = this.tabs.get(this.active_tab) {
                        let cmd = if snippet.command.ends_with('\n') || snippet.command.ends_with('\r') {
                            snippet.command.clone()
                        } else {
                            format!("{}\r", snippet.command)
                        };
                        tab.view.update(cx, |view, cx| {
                            view.send_text(&cmd);
                            view.focus(window, cx);
                        });
                    }
                }
                SidebarEvent::VaultChanged => {
                    cx.notify();
                }
            },
        );

        let mut workspace = Self {
            theme,
            mono_font_family,
            ui_font_family,
            font_size: DEFAULT_FONT_SIZE,
            tabs: Vec::new(),
            active_tab: 0,
            sidebar,
            _sidebar_subscription: sidebar_subscription,
            sidebar_open: true,
            quick_connect: None,
        };

        workspace.add_local_tab(window, cx);
        workspace
    }

    fn add_local_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let font_family = self.mono_font_family.clone();
        let font_size = self.font_size;
        let theme = self.theme.clone();

        let created = cx.new(|cx| {
            TerminalView::spawn_local(font_family, font_size, theme, cx).unwrap_or_else(|err| {
                error!("failed to spawn local PTY terminal: {err}");
                panic!("failed to spawn local PTY terminal: {err}");
            })
        });
        self.register_tab(created, window, cx);
    }

    fn add_ssh_tab(&mut self, config: SshConfig, window: &mut Window, cx: &mut Context<Self>) {
        let font_family = self.mono_font_family.clone();
        let font_size = self.font_size;
        let theme = self.theme.clone();

        let created = cx.new(|cx| {
            TerminalView::spawn_ssh(config, font_family, font_size, theme, cx).unwrap_or_else(
                |err| {
                    error!("failed to spawn SSH terminal: {err}");
                    panic!("failed to spawn SSH terminal: {err}");
                },
            )
        });
        self.register_tab(created, window, cx);
    }

    fn register_tab(
        &mut self,
        created: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = created.read(cx).id();
        let subscription = cx.subscribe_in(
            &created,
            window,
            move |this, _entity, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::TitleChanged | TerminalViewEvent::Exited => {
                    this.sync_window_title(window, cx);
                    cx.notify();
                }
                TerminalViewEvent::RequestClose => {
                    this.close_tab_by_id(tab_id, window, cx);
                }
            },
        );

        self.tabs.push(Tab {
            id: tab_id,
            view: created.clone(),
            _subscription: subscription,
        });
        self.active_tab = self.tabs.len() - 1;
        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn open_quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| QuickConnectModal::new(theme, ui_font, window, cx));
        let subscription = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &QuickConnectEvent, window, cx| match event {
                QuickConnectEvent::Connect(config) => {
                    let config = config.clone();
                    this.quick_connect = None;
                    this.add_ssh_tab(config, window, cx);
                }
                QuickConnectEvent::Cancel => {
                    this.quick_connect = None;
                    if let Some(tab) = this.tabs.get(this.active_tab) {
                        tab.view.update(cx, |view, cx| view.focus(window, cx));
                    }
                    cx.notify();
                }
            },
        );

        self.quick_connect = Some(ActiveModal {
            view: modal,
            _subscription: subscription,
        });
        cx.notify();
    }

    fn select_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.tabs.len() {
            return;
        }
        self.active_tab = index;
        self.tabs[index]
            .view
            .update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn close_tab_at(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs.remove(index);

        if self.tabs.is_empty() {
            window.remove_window();
            return;
        }

        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if index < self.active_tab {
            self.active_tab -= 1;
        }

        self.tabs[self.active_tab]
            .view
            .update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn close_tab_by_id(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(idx) = self.tabs.iter().position(|tab| tab.id == id) {
            self.close_tab_at(idx, window, cx);
        }
    }

    fn update_font_size(&mut self, new_size: f32, cx: &mut Context<Self>) {
        let clamped = new_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (clamped - self.font_size).abs() < f32::EPSILON {
            return;
        }
        self.font_size = clamped;
        for tab in &self.tabs {
            tab.view.update(cx, |view, cx| {
                view.set_font_size(clamped, cx);
            });
        }
        cx.notify();
    }

    fn sync_window_title(&self, window: &mut Window, cx: &App) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let title = tab.view.read(cx).title();
            window.set_window_title(&format!("{title} — Fjord"));
        } else {
            window.set_window_title("Fjord");
        }
    }

    fn connect_saved_host(
        &mut self,
        profile: &HostProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let username = profile
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".to_string())
            });
        let config = SshConfig {
            host: profile.hostname.clone(),
            port: profile.port,
            username,
            auth: SshAuth::Agent,
            host_key_policy: Default::default(),
            term: "xterm-256color".to_string(),
            size: Default::default(),
        };
        self.add_ssh_tab(config, window, cx);
    }

    fn on_new_tab(&mut self, _: &NewTab, window: &mut Window, cx: &mut Context<Self>) {
        self.add_local_tab(window, cx);
    }

    fn on_toggle_sidebar(&mut self, _: &ToggleSidebar, window: &mut Window, cx: &mut Context<Self>) {
        self.sidebar_open = !self.sidebar_open;
        if !self.sidebar_open {
            if let Some(tab) = self.tabs.get(this_active_tab(self.active_tab, self.tabs.len())) {
                tab.view.update(cx, |view, cx| view.focus(window, cx));
            }
        }
        cx.notify();
    }

    fn on_quick_connect(&mut self, _: &QuickConnect, window: &mut Window, cx: &mut Context<Self>) {
        if self.quick_connect.is_some() {
            self.quick_connect = None;
            if let Some(tab) = self.tabs.get(self.active_tab) {
                tab.view.update(cx, |view, cx| view.focus(window, cx));
            }
            cx.notify();
        } else {
            self.open_quick_connect(window, cx);
        }
    }

    fn on_close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        self.close_tab_at(self.active_tab, window, cx);
    }

    fn on_next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        if self.tabs.len() > 1 {
            let next = (self.active_tab + 1) % self.tabs.len();
            self.select_tab(next, window, cx);
        }
    }

    fn on_prev_tab(&mut self, _: &PrevTab, window: &mut Window, cx: &mut Context<Self>) {
        if self.tabs.len() > 1 {
            let prev = if self.active_tab == 0 {
                self.tabs.len() - 1
            } else {
                self.active_tab - 1
            };
            self.select_tab(prev, window, cx);
        }
    }

    fn on_zoom_in(&mut self, _: &ZoomIn, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(self.font_size + 1.0, cx);
    }

    fn on_zoom_out(&mut self, _: &ZoomOut, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(self.font_size - 1.0, cx);
    }

    fn on_zoom_reset(&mut self, _: &ZoomReset, _window: &mut Window, cx: &mut Context<Self>) {
        self.update_font_size(DEFAULT_FONT_SIZE, cx);
    }

    fn render_tab_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let active_idx = self.active_tab;
        let show_zoom_badge = (self.font_size - DEFAULT_FONT_SIZE).abs() > 0.1;
        let zoom_percent = ((self.font_size / DEFAULT_FONT_SIZE) * 100.0).round() as u32;

        let tab_items: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(idx, tab)| {
                let is_active = idx == active_idx;
                let view_ref = tab.view.read(cx);
                let title = view_ref.title();
                let is_exited = view_ref.is_exited();
                let kind = view_ref.kind();
                let tab_id = tab.id;
                let tab_theme = theme.clone();
                let dot_color = if is_exited {
                    theme.status_exited
                } else {
                    match kind {
                        SessionKind::Local => theme.status_active,
                        SessionKind::Ssh => theme.accent,
                    }
                };

                div()
                    .id(("tab", tab_id.as_u128() as usize))
                    .group("tab-item")
                    .relative()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .h(px(30.0))
                    .min_w(px(110.0))
                    .max_w(px(220.0))
                    .px(px(11.0))
                    .rounded_t(px(7.0))
                    .cursor_pointer()
                    .when(is_active, |s| {
                        s.bg(tab_theme.tab_active_bg)
                            .border_t_1()
                            .border_l_1()
                            .border_r_1()
                            .border_color(tab_theme.tab_border)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(!is_active, |s| {
                        s.text_color(tab_theme.text_secondary)
                            .hover(|h| h.bg(tab_theme.tab_hover_bg).text_color(tab_theme.text_primary))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_tab(idx, window, cx);
                    }))
                    // Subtle top accent line on active tab
                    .when(is_active, |s| {
                        s.child(
                            div()
                                .absolute()
                                .top(px(0.0))
                                .left(px(10.0))
                                .right(px(10.0))
                                .h(px(2.0))
                                .rounded_b(px(2.0))
                                .bg(tab_theme.accent),
                        )
                    })
                    // Session status dot
                    .child(
                        div()
                            .flex_none()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .bg(dot_color),
                    )
                    // Tab title
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(12.0))
                            .child(title),
                    )
                    // Close button
                    .child(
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
                            .hover(|h| {
                                h.bg(tab_theme.button_hover_bg)
                                    .text_color(tab_theme.text_primary)
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_tab_by_id(tab_id, window, cx);
                            }))
                            .child("×"),
                    )
            })
            .collect();

        let titlebar = div()
            .id("titlebar")
            .window_control_area(WindowControlArea::Drag)
            .flex()
            .items_end()
            .w_full()
            .h(px(TITLEBAR_HEIGHT))
            .bg(theme.chrome_bg)
            .border_b_1()
            .border_color(theme.chrome_border)
            .font_family(self.ui_font_family.clone())
            // Reserve left gutter for macOS traffic light buttons.
            .when(cfg!(target_os = "macos"), |s| {
                s.child(div().flex_none().w(px(78.0)).h_full())
            })
            .when(!cfg!(target_os = "macos"), |s| {
                s.child(div().flex_none().w(px(10.0)).h_full())
            })
            // Tabs container
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(px(4.0))
                    .h_full()
                    .overflow_hidden()
                    .children(tab_items),
            )
            // New tab `+` button
            .child(
                div()
                    .id("new-tab-button")
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .ml(px(6.0))
                    .mb(px(5.0))
                    .w(px(26.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .text_size(px(16.0))
                    .text_color(theme.text_secondary)
                    .cursor_pointer()
                    .hover(|h| {
                        h.bg(theme.button_hover_bg)
                            .text_color(theme.text_primary)
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.add_local_tab(window, cx);
                    }))
                    .child("+"),
            )
            // Draggable spacer
            .child(div().flex_1().h_full())
            // Right utility area (zoom indicator + Quick Connect SSH button)
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .h_full()
                    .pr(px(12.0))
                    .when(show_zoom_badge, |s| {
                        s.child(
                            div()
                                .id("zoom-reset-badge")
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .bg(theme.tab_hover_bg)
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.bg(theme.button_hover_bg)
                                        .text_color(theme.text_primary)
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.update_font_size(DEFAULT_FONT_SIZE, cx);
                                }))
                                .child(format!("{zoom_percent}%")),
                        )
                    })
                    .child(
                        div()
                            .id("toggle-sidebar-btn")
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(if self.sidebar_open {
                                theme.button_hover_bg
                            } else {
                                theme.tab_hover_bg
                            })
                            .border_1()
                            .border_color(theme.tab_border)
                            .text_size(px(11.5))
                            .text_color(if self.sidebar_open {
                                theme.text_primary
                            } else {
                                theme.text_secondary
                            })
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.sidebar_open = !this.sidebar_open;
                                if !this.sidebar_open {
                                    if let Some(tab) = this.tabs.get(this.active_tab) {
                                        tab.view.update(cx, |v, cx| v.focus(window, cx));
                                    }
                                }
                                cx.notify();
                            }))
                            .child("Hosts"),
                    )
                    .child(
                        div()
                            .id("quick-connect-ssh-btn")
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .px(px(9.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(theme.tab_hover_bg)
                            .border_1()
                            .border_color(theme.tab_border)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_quick_connect(window, cx);
                            }))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(theme.accent),
                            )
                            .child("SSH"),
                    ),
            );

        // On Windows, add native-styled client-side window control buttons (Min / Max / Close).
        #[cfg(target_os = "windows")]
        let titlebar = titlebar.child(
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
                        .w(px(44.0))
                        .h_full()
                        .text_size(px(12.0))
                        .text_color(theme.text_secondary)
                        .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                        .child("—"),
                )
                .child(
                    div()
                        .id("win-max")
                        .window_control_area(WindowControlArea::Max)
                        .flex()
                        .items_center()
                        .justify_center()
                        .w(px(44.0))
                        .h_full()
                        .text_size(px(12.0))
                        .text_color(theme.text_secondary)
                        .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                        .child("□"),
                )
                .child(
                    div()
                        .id("win-close")
                        .window_control_area(WindowControlArea::Close)
                        .flex()
                        .items_center()
                        .justify_center()
                        .w(px(44.0))
                        .h_full()
                        .text_size(px(14.0))
                        .text_color(theme.text_secondary)
                        .hover(|h| h.bg(gpui::rgb(0xc42b1c)).text_color(gpui::white()))
                        .child("×"),
                ),
        );

        titlebar
    }
}

impl Render for Workspace {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_view = self.tabs.get(self.active_tab).map(|tab| tab.view.clone());
        let modal_view = self.quick_connect.as_ref().map(|m| m.view.clone());

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(self.theme.terminal_bg)
            .on_action(cx.listener(Self::on_new_tab))
            .on_action(cx.listener(Self::on_quick_connect))
            .on_action(cx.listener(Self::on_toggle_sidebar))
            .on_action(cx.listener(Self::on_close_tab))
            .on_action(cx.listener(Self::on_next_tab))
            .on_action(cx.listener(Self::on_prev_tab))
            .on_action(cx.listener(|this, _: &SelectTab1, w, cx| this.select_tab(0, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab2, w, cx| this.select_tab(1, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab3, w, cx| this.select_tab(2, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab4, w, cx| this.select_tab(3, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab5, w, cx| this.select_tab(4, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab6, w, cx| this.select_tab(5, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab7, w, cx| this.select_tab(6, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab8, w, cx| this.select_tab(7, w, cx)))
            .on_action(cx.listener(|this, _: &SelectTab9, w, cx| {
                if !this.tabs.is_empty() {
                    this.select_tab(this.tabs.len() - 1, w, cx);
                }
            }))
            .on_action(cx.listener(Self::on_zoom_in))
            .on_action(cx.listener(Self::on_zoom_out))
            .on_action(cx.listener(Self::on_zoom_reset))
            .child(self.render_tab_bar(cx))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .when(self.sidebar_open, |row| row.child(self.sidebar.clone()))
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .overflow_hidden()
                            .when_some(active_view, |container, view| container.child(view)),
                    ),
            )
            .when_some(modal_view, |root, modal| root.child(modal))
    }
}

fn this_active_tab(active: usize, len: usize) -> usize {
    if len == 0 { 0 } else { active.min(len - 1) }
}
