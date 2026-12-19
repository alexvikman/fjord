//! Top-level Fjord window workspace: integrated titlebar, tab strip, vault sidebar, active terminal, and modals.

use std::collections::HashSet;
use std::sync::Arc;

use fjord_ssh::forward::PortForwardManager;
use fjord_ssh::ssh::{SshAuth, SshConfig};
use fjord_ssh::ssh_config::load_default_ssh_config;
use fjord_vault::{HostGroup, HostProfile};
use gpui::{
    AnyElement, App, Context, Entity, SharedString, Subscription, Window, WindowControlArea, div,
    prelude::*, px,
};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::actions::{
    CloseTab, ImportSshConfig, NewTab, NextTab, OpenCommandPalette, OpenSftp, OpenTools, PrevTab,
    QuickConnect, SelectTab1, SelectTab2, SelectTab3, SelectTab4, SelectTab5, SelectTab6,
    SelectTab7, SelectTab8, SelectTab9, ToggleSidebar, ZoomIn, ZoomOut, ZoomReset,
};
use crate::command_palette::{CommandPalette, PaletteCommand, PaletteEvent};
use crate::quick_connect::{QuickConnectEvent, QuickConnectModal};
use crate::sftp_modal::{SftpModal, SftpModalEvent};
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::terminal_view::{SessionKind, TerminalView, TerminalViewEvent};
use crate::theme::{Theme, resolve_mono_font_family, resolve_ui_font_family};
use crate::tools_modal::{ToolsModal, ToolsModalEvent};

const DEFAULT_FONT_SIZE: f32 = 13.5;
const MIN_FONT_SIZE: f32 = 9.0;
const MAX_FONT_SIZE: f32 = 28.0;
const TITLEBAR_HEIGHT: f32 = 38.0;

struct Tab {
    id: Uuid,
    view: Entity<TerminalView>,
    _subscription: Subscription,
}

enum ActiveOverlay {
    QuickConnect {
        view: Entity<QuickConnectModal>,
        _sub: Subscription,
    },
    CommandPalette {
        view: Entity<CommandPalette>,
        _sub: Subscription,
    },
    Sftp {
        view: Entity<SftpModal>,
        _sub: Subscription,
    },
    Tools {
        view: Entity<ToolsModal>,
        _sub: Subscription,
    },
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
    forwards: Arc<PortForwardManager>,
    overlay: Option<ActiveOverlay>,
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
                    this.run_snippet_text(&snippet.command, window, cx);
                }
                SidebarEvent::VaultChanged => {
                    if let Some(ActiveOverlay::Tools { view, .. }) = &this.overlay {
                        let snap = this.sidebar.read(cx).snapshot().clone();
                        view.update(cx, |tools, cx| tools.update_snapshot(snap, cx));
                    }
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
            forwards: Arc::new(PortForwardManager::new()),
            overlay: None,
        };

        workspace.add_local_tab(window, cx);
        workspace
    }

    fn focus_active_terminal(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            tab.view.update(cx, |view, cx| view.focus(window, cx));
        }
    }

    fn active_ssh_config(&self, cx: &App) -> Option<SshConfig> {
        self.tabs
            .get(self.active_tab)
            .and_then(|tab| tab.view.read(cx).ssh_config().cloned())
    }

    fn run_snippet_text(&mut self, command: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let payload = if command.ends_with('\n') || command.ends_with('\r') {
                command.to_string()
            } else {
                format!("{command}\r")
            };
            tab.view.update(cx, |view, cx| {
                view.send_text(&payload);
                view.focus(window, cx);
            });
        }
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

    fn close_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.overlay = None;
        self.focus_active_terminal(window, cx);
        cx.notify();
    }

    fn open_quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| QuickConnectModal::new(theme, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &QuickConnectEvent, window, cx| match event {
                QuickConnectEvent::Connect(config) => {
                    let config = config.clone();
                    this.overlay = None;
                    this.add_ssh_tab(config, window, cx);
                }
                QuickConnectEvent::Cancel => {
                    this.close_overlay(window, cx);
                }
            },
        );
        self.overlay = Some(ActiveOverlay::QuickConnect {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let has_ssh = self.active_ssh_config(cx).is_some();
        let vault_snap = {
            let sb = self.sidebar.read(cx);
            sb.is_unlocked().then(|| sb.snapshot().clone())
        };

        let palette = cx.new(|cx| {
            CommandPalette::new(theme, ui_font, vault_snap.as_ref(), has_ssh, window, cx)
        });
        let sub = cx.subscribe_in(
            &palette,
            window,
            |this, _, event: &PaletteEvent, window, cx| match event {
                PaletteEvent::Cancel => this.close_overlay(window, cx),
                PaletteEvent::Execute(cmd) => {
                    let cmd = cmd.clone();
                    this.overlay = None;
                    this.execute_palette_command(cmd, window, cx);
                }
            },
        );
        self.overlay = Some(ActiveOverlay::CommandPalette {
            view: palette,
            _sub: sub,
        });
        cx.notify();
    }

    fn open_sftp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ssh_cfg) = self.active_ssh_config(cx) else {
            return;
        };
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| SftpModal::new(ssh_cfg, theme, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &SftpModalEvent, window, cx| match event {
                SftpModalEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::Sftp {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    fn open_tools(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            self.sidebar_open = true;
            cx.notify();
            return;
        }
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let snapshot = self.sidebar.read(cx).snapshot().clone();
        let active_ssh = self.active_ssh_config(cx);
        let forwards = Arc::clone(&self.forwards);

        let modal = cx.new(|cx| {
            ToolsModal::new(theme, ui_font, snapshot, active_ssh, forwards, window, cx)
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &ToolsModalEvent, window, cx| match event {
                ToolsModalEvent::SaveSnippet(snippet) => {
                    let s = snippet.clone();
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.save_snippet(s, cx);
                    });
                }
                ToolsModalEvent::DeleteSnippet(id) => {
                    let id = *id;
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.delete_snippet(id, cx);
                    });
                }
                ToolsModalEvent::RunSnippet(snippet) => {
                    let cmd = snippet.command.clone();
                    this.overlay = None;
                    this.run_snippet_text(&cmd, window, cx);
                    cx.notify();
                }
                ToolsModalEvent::SaveForward(rule) => {
                    let r = rule.clone();
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.save_forward(r, cx);
                    });
                }
                ToolsModalEvent::DeleteForward(id) => {
                    let id = *id;
                    this.sidebar.update(cx, |sb, cx| {
                        let _ = sb.delete_forward(id, cx);
                    });
                }
                ToolsModalEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::Tools {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    fn import_ssh_config(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            self.sidebar_open = true;
            cx.notify();
            return;
        }
        let entries = match load_default_ssh_config() {
            Ok(list) => list,
            Err(err) => {
                warn!("~/.ssh/config import skipped: {err}");
                return;
            }
        };
        if entries.is_empty() {
            return;
        }

        self.sidebar.update(cx, |sb, cx| {
            let existing_keys: HashSet<String> = sb
                .snapshot()
                .hosts
                .iter()
                .map(|h| format!("{}:{}:{}", h.hostname.to_lowercase(), h.port, h.name.to_lowercase()))
                .collect();

            let group_id = if let Some(existing) = sb
                .snapshot()
                .groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case("SSH Config"))
            {
                existing.id
            } else {
                let group = HostGroup::new("SSH Config", None);
                let id = group.id;
                let _ = sb.save_group(group, cx);
                id
            };

            let mut imported = 0usize;
            for entry in entries {
                let key = format!(
                    "{}:{}:{}",
                    entry.hostname.to_lowercase(),
                    entry.port,
                    entry.alias.to_lowercase()
                );
                if existing_keys.contains(&key) {
                    continue;
                }
                let profile = HostProfile::new(
                    entry.alias,
                    entry.hostname,
                    entry.port,
                    entry.username,
                    Some(group_id),
                );
                if sb.save_host(profile, cx).is_ok() {
                    imported += 1;
                }
            }
            info!(imported, "imported hosts from ~/.ssh/config into encrypted vault");
        });
        self.sidebar_open = true;
        cx.notify();
    }

    fn execute_palette_command(
        &mut self,
        cmd: PaletteCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match cmd {
            PaletteCommand::NewLocalTab => self.add_local_tab(window, cx),
            PaletteCommand::QuickConnectSsh => self.open_quick_connect(window, cx),
            PaletteCommand::OpenSftp => self.open_sftp(window, cx),
            PaletteCommand::OpenSnippetsAndForwards => self.open_tools(window, cx),
            PaletteCommand::ImportSshConfig => self.import_ssh_config(window, cx),
            PaletteCommand::ToggleSidebar => {
                self.sidebar_open = !self.sidebar_open;
                self.focus_active_terminal(window, cx);
                cx.notify();
            }
            PaletteCommand::ClearTerminal => {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    tab.view.update(cx, |v, cx| {
                        v.send_text("\x0c");
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::ZoomIn => self.update_font_size(self.font_size + 1.0, cx),
            PaletteCommand::ZoomOut => self.update_font_size(self.font_size - 1.0, cx),
            PaletteCommand::ZoomReset => self.update_font_size(DEFAULT_FONT_SIZE, cx),
            PaletteCommand::ConnectHost(profile) => self.connect_saved_host(&profile, window, cx),
            PaletteCommand::RunSnippet(snippet) => {
                self.run_snippet_text(&snippet.command, window, cx);
            }
        }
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
            self.focus_active_terminal(window, cx);
        }
        cx.notify();
    }

    fn on_quick_connect(&mut self, _: &QuickConnect, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.overlay, Some(ActiveOverlay::QuickConnect { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_quick_connect(window, cx);
        }
    }

    fn on_open_palette(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(self.overlay, Some(ActiveOverlay::CommandPalette { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_command_palette(window, cx);
        }
    }

    fn on_open_sftp(&mut self, _: &OpenSftp, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.overlay, Some(ActiveOverlay::Sftp { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_sftp(window, cx);
        }
    }

    fn on_open_tools(&mut self, _: &OpenTools, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.overlay, Some(ActiveOverlay::Tools { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_tools(window, cx);
        }
    }

    fn on_import_ssh_config(
        &mut self,
        _: &ImportSshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.import_ssh_config(window, cx);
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
        let has_active_ssh = self.active_ssh_config(cx).is_some();
        let active_tunnels = self.forwards.active_summaries().len();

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
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(12.0))
                            .child(title),
                    )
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
            .when(cfg!(target_os = "macos"), |s| {
                s.child(div().flex_none().w(px(78.0)).h_full())
            })
            .when(!cfg!(target_os = "macos"), |s| {
                s.child(div().flex_none().w(px(10.0)).h_full())
            })
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(px(4.0))
                    .h_full()
                    .overflow_hidden()
                    .children(tab_items),
            )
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
            .child(div().flex_1().h_full())
            // Right utility bar
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .h_full()
                    .pr(px(10.0))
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
                    .when(has_active_ssh, |s| {
                        s.child(
                            div()
                                .id("open-sftp-btn")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(theme.tab_hover_bg)
                                .border_1()
                                .border_color(theme.tab_border)
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.bg(theme.button_hover_bg)
                                        .text_color(theme.text_primary)
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_sftp(window, cx);
                                }))
                                .child("SFTP"),
                        )
                    })
                    .child(
                        div()
                            .id("open-tools-btn")
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(theme.tab_hover_bg)
                            .border_1()
                            .border_color(theme.tab_border)
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_tools(window, cx);
                            }))
                            .when(active_tunnels > 0, |el| {
                                el.child(
                                    div()
                                        .w(px(6.0))
                                        .h(px(6.0))
                                        .rounded_full()
                                        .bg(theme.status_active),
                                )
                            })
                            .child(if active_tunnels > 0 {
                                format!("Tools ({active_tunnels})")
                            } else {
                                "Tools".to_string()
                            }),
                    )
                    .child(
                        div()
                            .id("toggle-sidebar-btn")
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
                            .text_size(px(11.0))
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
                                    this.focus_active_terminal(window, cx);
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
                            .text_size(px(11.0))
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

    fn render_overlay(&self) -> Option<AnyElement> {
        match &self.overlay {
            Some(ActiveOverlay::QuickConnect { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::CommandPalette { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::Sftp { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::Tools { view, .. }) => Some(view.clone().into_any_element()),
            None => None,
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_view = self.tabs.get(self.active_tab).map(|tab| tab.view.clone());
        let overlay = self.render_overlay();

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(self.theme.terminal_bg)
            .on_action(cx.listener(Self::on_new_tab))
            .on_action(cx.listener(Self::on_quick_connect))
            .on_action(cx.listener(Self::on_open_palette))
            .on_action(cx.listener(Self::on_open_sftp))
            .on_action(cx.listener(Self::on_open_tools))
            .on_action(cx.listener(Self::on_import_ssh_config))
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
            .when_some(overlay, |root, ov| root.child(ov))
    }
}
