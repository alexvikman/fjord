//! Top-level Fjord window workspace: first-run setup screen, integrated titlebar, tab strip,
//! vault sidebar, active terminal, Settings view, and overlays.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use fjord_ssh::forward::PortForwardManager;
use fjord_ssh::ssh::{HostKeyPolicy, SshAuth, SshConfig};
use fjord_ssh::ssh_config::load_default_ssh_config;
use fjord_vault::{HostGroup, HostProfile, LocalAppConfig, VaultSettings, VaultStore};
use gpui::{
    AnyElement, App, Context, CursorStyle, Entity, MouseButton, MouseMoveEvent, MouseUpEvent,
    PromptButton, PromptLevel, SharedString, Subscription, Task, Window, WindowControlArea, div,
    prelude::*, px,
};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::actions::{
    ClosePane, CloseTab, Find, FocusNextPane, FocusPrevPane, ImportSshConfig, NewTab, NextTab,
    OpenCommandPalette, OpenConnectionManager, OpenSettings, OpenSftp, OpenTools, PrevTab,
    QuickConnect, Quit, SelectTab1, SelectTab2, SelectTab3, SelectTab4, SelectTab5, SelectTab6,
    SelectTab7, SelectTab8, SelectTab9, SplitDown, SplitRight, SplitRightSsh, ToggleSidebar,
    ZoomIn, ZoomOut, ZoomReset,
};
use crate::command_palette::{CommandPalette, PaletteCommand, PaletteEvent};
use crate::connection_manager::{ConnectionManagerEvent, ConnectionManagerModal};
use crate::ipc::{IpcCommand, IpcServerHandle, SplitDirection, resolve_existing_cwd};
use crate::pane_tree::{PaneNode, SplitAxis};
use crate::quick_connect::{QuickConnectEvent, QuickConnectModal};
use crate::settings_modal::{SettingsEvent, SettingsModal};
use crate::setup_screen::{SetupEvent, SetupScreen};
use crate::sftp_modal::{SftpModal, SftpModalEvent};
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::terminal_view::{SessionKind, TerminalFontConfig, TerminalView, TerminalViewEvent};
use crate::theme::{
    ColorScheme, Theme, all_installed_fonts, available_mono_fonts, load_all_color_schemes,
    resolve_mono_font_family, resolve_startup_mono_font_family, resolve_ui_font_family,
    sync_native_window_appearance,
};
use crate::tools_modal::{ToolsModal, ToolsModalEvent};

const DEFAULT_FONT_SIZE: f32 = 13.0;
const MIN_FONT_SIZE: f32 = 8.0;
const MAX_FONT_SIZE: f32 = 32.0;
const SIDEBAR_WIDTH_PX: f32 = 260.0;
const SPLITTER_THICKNESS_PX: f32 = 5.0;

struct PaneEntry {
    view: Entity<TerminalView>,
    _subscription: Subscription,
}

struct Tab {
    id: Uuid,
    root: Option<PaneNode<PaneEntry>>,
    active_pane: Uuid,
}

impl Tab {
    fn active_view(&self) -> Option<&Entity<TerminalView>> {
        let root = self.root.as_ref()?;
        root.find(self.active_pane)
            .map(|p| &p.view)
            .or_else(|| root.find(root.first_leaf_id()).map(|p| &p.view))
    }

    fn pane_count(&self) -> usize {
        self.root.as_ref().map_or(0, PaneNode::pane_count)
    }

    fn for_each_view(&self, f: &mut impl FnMut(&Entity<TerminalView>)) {
        if let Some(root) = &self.root {
            root.for_each_leaf(&mut |_, entry| f(&entry.view));
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SplitDrag {
    split_id: Uuid,
    axis: SplitAxis,
    start_pos: f32,
    start_ratio: f32,
    extent: f32,
}

struct ActiveSetup {
    view: Entity<SetupScreen>,
    _sub: Subscription,
}

enum ActiveOverlay {
    ConnectionManager {
        view: Entity<ConnectionManagerModal>,
        _sub: Subscription,
    },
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
    Settings {
        view: Entity<SettingsModal>,
        _sub: Subscription,
    },
}

/// Main window view hosting the first-run setup screen, tab bar, vault sidebar, terminals, and modals.
pub struct Workspace {
    config: LocalAppConfig,
    schemes: Vec<ColorScheme>,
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
    setup_screen: Option<ActiveSetup>,
    overlay: Option<ActiveOverlay>,
    split_drag: Option<SplitDrag>,
    quick_connect_split: Option<SplitAxis>,
    quit_prompt_open: bool,
    confirmed_close: bool,
    _ipc_server: Option<IpcServerHandle>,
    _ipc_task: Task<()>,
}

impl Workspace {
    pub fn new(
        window: &mut Window,
        initial_command: Option<IpcCommand>,
        ipc_rx: async_channel::Receiver<IpcCommand>,
        ipc_server: Option<IpcServerHandle>,
        cx: &mut Context<Self>,
    ) -> Self {
        let config = LocalAppConfig::load();
        let schemes = load_all_color_schemes();
        let theme = Theme::compose(&config.ui_theme, &config.color_scheme, &schemes);
        // Avoid enumerating all ~500 OS fonts at startup; Settings scans installed fonts lazily.
        let mono_font_family: SharedString =
            resolve_startup_mono_font_family(config.font_family.as_deref()).into();
        let ui_font_family: SharedString = resolve_ui_font_family().into();
        let font_size = config.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);

        let needs_setup = !config.onboarding_completed && !VaultStore::open(&config.vault_dir).exists();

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

        let weak_ipc = cx.entity().downgrade();
        let ipc_task = window.spawn(cx, async move |cx| {
            while let Ok(cmd) = ipc_rx.recv().await {
                let keep_running = cx
                    .update(|window, cx| {
                        let Some(entity) = weak_ipc.upgrade() else {
                            return false;
                        };
                        entity.update(cx, |this, cx| {
                            this.handle_ipc_command(cmd, window, cx);
                        });
                        true
                    })
                    .unwrap_or(false);
                if !keep_running {
                    break;
                }
            }
        });

        let mut workspace = Self {
            config,
            schemes,
            theme,
            mono_font_family,
            ui_font_family,
            font_size,
            tabs: Vec::new(),
            active_tab: 0,
            sidebar,
            _sidebar_subscription: sidebar_subscription,
            sidebar_open: false,
            forwards: Arc::new(PortForwardManager::new()),
            setup_screen: None,
            overlay: None,
            split_drag: None,
            quick_connect_split: None,
            quit_prompt_open: false,
            confirmed_close: false,
            _ipc_server: ipc_server,
            _ipc_task: ipc_task,
        };

        let weak_self = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let Some(entity) = weak_self.upgrade() else {
                return true;
            };
            entity.update(cx, |this, cx| this.handle_window_should_close(window, cx))
        });

        sync_native_window_appearance(window, workspace.theme.is_dark());

        if needs_setup {
            workspace.show_setup_screen(window, cx);
        } else if let Some(cmd) = initial_command {
            let opens_primary_tab = matches!(
                cmd,
                IpcCommand::NewTab { .. } | IpcCommand::Ssh { split: None, .. }
            );
            if !opens_primary_tab {
                workspace.add_local_tab(window, cx);
            }
            workspace.handle_ipc_command(cmd, window, cx);
            if workspace.tabs.is_empty() {
                workspace.add_local_tab(window, cx);
            }
        } else {
            workspace.add_local_tab(window, cx);
        }

        workspace
    }

    fn show_setup_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.overlay = None;
        let cfg = self.config.clone();
        let schemes = self.schemes.clone();
        let ui_font = self.ui_font_family.clone();
        let view = cx.new(|cx| SetupScreen::new(cfg, schemes, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &view,
            window,
            |this, _, event: &SetupEvent, window, cx| match event {
                SetupEvent::ThemeChanged {
                    ui_theme_id,
                    color_scheme_id,
                } => {
                    this.config.ui_theme = ui_theme_id.clone();
                    this.config.color_scheme = color_scheme_id.clone();
                    this.apply_config_live(window, cx);
                }
                SetupEvent::Complete { config } => {
                    this.config = config.clone();
                    this.setup_screen = None;
                    this.apply_config_live(window, cx);
                    this.sidebar.update(cx, |sb, cx| {
                        sb.reload_from_config(config.clone(), cx);
                    });
                    this.sidebar_open = false;
                    if this.tabs.is_empty() {
                        this.add_local_tab(window, cx);
                    } else {
                        this.focus_active_terminal(window, cx);
                    }
                    cx.notify();
                }
            },
        );
        self.setup_screen = Some(ActiveSetup { view, _sub: sub });
        window.set_window_title("Welcome — Fjord");
        cx.notify();
    }

    fn current_font_config(&self) -> TerminalFontConfig {
        TerminalFontConfig {
            family: self.mono_font_family.clone(),
            size: self.font_size,
            line_height: self.config.line_height.clamp(1.0, 1.8),
            weight: self.config.font_weight.clone(),
            ligatures: self.config.font_ligatures,
        }
    }

    fn apply_config_live(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme = Theme::compose(
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        sync_native_window_appearance(window, self.theme.is_dark());
        self.font_size = self.config.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.mono_font_family =
            resolve_mono_font_family(window, self.config.font_family.as_deref()).into();

        let new_theme = self.theme.clone();
        let new_font_cfg = self.current_font_config();
        let new_size = self.font_size;
        let cursor_style = self.config.cursor_style.clone();
        let scrollback_lines = self.config.scrollback_lines.clamp(500, 100_000);

        self.sidebar.update(cx, |sb, cx| {
            sb.set_theme(new_theme.clone(), cx);
            sb.save_vault_settings(
                VaultSettings {
                    font_size: new_size,
                    line_height: self.config.line_height.clamp(1.0, 1.8),
                    font_weight: self.config.font_weight.clone(),
                    font_ligatures: self.config.font_ligatures,
                    scrollback_lines,
                    default_username: self.config.default_ssh_user.clone(),
                    ui_theme: self.config.ui_theme.clone(),
                    color_scheme: self.config.color_scheme.clone(),
                    cursor_style: cursor_style.clone(),
                    updated_at: 0,
                },
                cx,
            );
        });

        for tab in &self.tabs {
            tab.for_each_view(&mut |view_entity| {
                view_entity.update(cx, |view, cx| {
                    view.set_theme(new_theme.clone(), cx);
                    view.set_font_config(new_font_cfg.clone(), cx);
                    view.set_scrollback_lines(scrollback_lines);
                    view.set_cursor_style(&cursor_style, cx);
                });
            });
        }
        cx.notify();
    }

    fn active_pane_view(&self) -> Option<Entity<TerminalView>> {
        self.tabs
            .get(self.active_tab)
            .and_then(|tab| tab.active_view().cloned())
    }

    fn focus_active_terminal(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(view) = self.active_pane_view() {
            view.update(cx, |view, cx| view.focus(window, cx));
        }
    }

    fn active_ssh_config(&self, cx: &App) -> Option<SshConfig> {
        self.active_pane_view()
            .and_then(|view| view.read(cx).ssh_config().cloned())
    }

    fn run_snippet_text(&mut self, command: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(view) = self.active_pane_view() {
            let payload = if command.ends_with('\n') || command.ends_with('\r') {
                command.to_string()
            } else {
                format!("{command}\r")
            };
            view.update(cx, |view, cx| {
                view.send_text(&payload);
                view.focus(window, cx);
            });
        }
    }

    fn subscribe_pane(
        &self,
        tab_id: Uuid,
        pane_id: Uuid,
        view: &Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Subscription {
        cx.subscribe_in(
            view,
            window,
            move |this, _entity, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::Focused => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::TitleChanged | TerminalViewEvent::Exited => {
                    this.sync_window_title(window, cx);
                    cx.notify();
                }
                TerminalViewEvent::RequestClose => {
                    this.close_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::SplitRight => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Vertical, window, cx);
                }
                TerminalViewEvent::SplitDown => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Horizontal, window, cx);
                }
            },
        )
    }

    fn add_local_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.add_local_tab_in(None, window, cx);
    }

    fn add_local_tab_in(
        &mut self,
        explicit_cwd: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let working_dir = explicit_cwd.or_else(|| {
            self.active_pane_view()
                .and_then(|v| v.read(cx).current_working_dir())
        });

        match TerminalView::spawn_local_entity(
            font_config,
            theme,
            &cursor_style,
            scrollback,
            working_dir,
            cx,
        ) {
            Ok(created) => self.register_tab(created, window, cx),
            Err(err) => {
                error!("failed to spawn local PTY terminal: {err}");
            }
        }
    }

    fn add_ssh_tab(&mut self, mut config: SshConfig, window: &mut Window, cx: &mut Context<Self>) {
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        match TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) {
            Ok(created) => self.register_tab(created, window, cx),
            Err(err) => {
                error!("failed to spawn SSH terminal: {err}");
            }
        }
    }

    fn register_tab(
        &mut self,
        created: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = Uuid::new_v4();
        let pane_id = created.read(cx).id();
        let subscription = self.subscribe_pane(tab_id, pane_id, &created, window, cx);

        self.tabs.push(Tab {
            id: tab_id,
            root: Some(PaneNode::new_leaf(
                pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: subscription,
                },
            )),
            active_pane: pane_id,
        });
        self.active_tab = self.tabs.len() - 1;
        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn split_active_pane_local(
        &mut self,
        axis: SplitAxis,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.split_active_pane_local_in(axis, None, window, cx);
    }

    fn split_active_pane_local_in(
        &mut self,
        axis: SplitAxis,
        explicit_cwd: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty() {
            self.add_local_tab_in(explicit_cwd, window, cx);
            return;
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let working_dir = explicit_cwd.or_else(|| {
            self.active_pane_view()
                .and_then(|v| v.read(cx).current_working_dir())
        });

        match TerminalView::spawn_local_entity(
            font_config,
            theme,
            &cursor_style,
            scrollback,
            working_dir,
            cx,
        ) {
            Ok(created) => self.attach_split_pane(axis, created, window, cx),
            Err(err) => {
                error!("failed to spawn local split pane: {err}");
            }
        }
    }

    fn split_active_pane_ssh(
        &mut self,
        axis: SplitAxis,
        mut config: SshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty() {
            self.add_ssh_tab(config, window, cx);
            return;
        }
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        match TerminalView::spawn_ssh_entity(
            config,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) {
            Ok(created) => self.attach_split_pane(axis, created, window, cx),
            Err(err) => {
                error!("failed to spawn SSH split pane: {err}");
            }
        }
    }

    fn attach_split_pane(
        &mut self,
        axis: SplitAxis,
        created: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(self.active_tab).map(|t| t.id) else {
            self.register_tab(created, window, cx);
            return;
        };
        let new_pane_id = created.read(cx).id();
        let subscription = self.subscribe_pane(tab_id, new_pane_id, &created, window, cx);

        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && let Some(root) = tab.root.take()
        {
            let target = tab.active_pane;
            let (updated_root, did_split) = root.split_pane(
                target,
                axis,
                new_pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: subscription,
                },
            );
            tab.root = Some(updated_root);
            if did_split {
                tab.active_pane = new_pane_id;
            }
        }

        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn focus_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let changed = self.active_tab != tab_idx || self.tabs[tab_idx].active_pane != pane_id;
        self.active_tab = tab_idx;
        self.tabs[tab_idx].active_pane = pane_id;
        if changed {
            self.sync_window_title(window, cx);
            cx.notify();
        }
    }

    fn cycle_pane(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let Some(root) = tab.root.as_ref() else {
            return;
        };
        let next_id = if forward {
            root.next_leaf_id(tab.active_pane)
        } else {
            root.prev_leaf_id(tab.active_pane)
        };
        if let Some(next_id) = next_id {
            tab.active_pane = next_id;
            if let Some(entry) = root.find(next_id) {
                entry.view.update(cx, |view, cx| view.focus(window, cx));
            }
            self.sync_window_title(window, cx);
            cx.notify();
        }
    }

    fn close_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let tab = &mut self.tabs[tab_idx];
        let Some(root) = tab.root.take() else {
            self.close_tab_at(tab_idx, false, window, cx);
            return;
        };

        let (remaining, next_focus) = root.remove_pane(pane_id);
        match remaining {
            None => {
                self.close_tab_at(tab_idx, false, window, cx);
            }
            Some(new_root) => {
                let focus_id = next_focus.unwrap_or_else(|| new_root.first_leaf_id());
                let focus_view = new_root.find(focus_id).map(|e| e.view.clone());
                tab.root = Some(new_root);
                tab.active_pane = focus_id;
                if tab_idx == self.active_tab {
                    if let Some(view) = focus_view {
                        view.update(cx, |v, cx| v.focus(window, cx));
                    }
                    self.sync_window_title(window, cx);
                }
                cx.notify();
            }
        }
    }

    fn close_active_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let tab_id = tab.id;
            let pane_id = tab.active_pane;
            self.close_pane_by_id(tab_id, pane_id, window, cx);
        }
    }

    fn close_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.overlay = None;
        self.focus_active_terminal(window, cx);
        cx.notify();
    }

    fn open_connection_manager(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        let sidebar = self.sidebar.clone();
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| ConnectionManagerModal::new(sidebar, theme, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, modal_entity, event: &ConnectionManagerEvent, window, cx| match event {
                ConnectionManagerEvent::Connect(profile) => {
                    let profile = profile.clone();
                    this.overlay = None;
                    this.connect_saved_host(&profile, window, cx);
                }
                ConnectionManagerEvent::SplitRight(profile) => {
                    let config = this.ssh_config_for_host(profile);
                    this.overlay = None;
                    this.split_active_pane_ssh(SplitAxis::Vertical, config, window, cx);
                }
                ConnectionManagerEvent::OpenSftp(profile) => {
                    let config = this.ssh_config_for_host(profile);
                    this.open_sftp_for_config(config, window, cx);
                }
                ConnectionManagerEvent::ImportSshConfig => {
                    match this.import_ssh_config_into_vault(cx) {
                        Ok(0) => {
                            modal_entity.update(cx, |m, cx| {
                                m.set_status(
                                    "All ~/.ssh/config hosts are already imported".to_string(),
                                    cx,
                                );
                            });
                        }
                        Ok(count) => {
                            modal_entity.update(cx, |m, cx| {
                                m.set_status(
                                    format!(
                                        "Imported {count} host{} from ~/.ssh/config",
                                        if count == 1 { "" } else { "s" }
                                    ),
                                    cx,
                                );
                            });
                        }
                        Err(err) => {
                            modal_entity.update(cx, |m, cx| {
                                m.set_status(err, cx);
                            });
                        }
                    }
                }
                ConnectionManagerEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::ConnectionManager {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    fn open_quick_connect(
        &mut self,
        split_axis: Option<SplitAxis>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_some() {
            return;
        }
        self.quick_connect_split = split_axis;
        let can_save = self.sidebar.read(cx).is_unlocked();
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| QuickConnectModal::new(can_save, theme, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &QuickConnectEvent, window, cx| match event {
                QuickConnectEvent::Connect { config, save_as } => {
                    let config = config.clone();
                    if let Some(name) = save_as {
                        let profile = HostProfile::new(
                            name.clone(),
                            config.host.clone(),
                            config.port,
                            Some(config.username.clone()),
                            None,
                        );
                        let _ = this.sidebar.update(cx, |sb, cx| sb.save_host(profile, cx));
                    }
                    let target_split = this.quick_connect_split.take();
                    this.overlay = None;
                    match target_split {
                        Some(axis) => this.split_active_pane_ssh(axis, config, window, cx),
                        None => this.add_ssh_tab(config, window, cx),
                    }
                }
                QuickConnectEvent::OpenConnectionManager => {
                    this.quick_connect_split = None;
                    this.open_connection_manager(window, cx);
                }
                QuickConnectEvent::Cancel => {
                    this.quick_connect_split = None;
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
        if self.setup_screen.is_some() {
            return;
        }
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

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        let config = self.config.clone();
        let schemes = self.schemes.clone();
        let mono_fonts = available_mono_fonts(window);
        let all_fonts = all_installed_fonts(window);
        let vault_unlocked = self.sidebar.read(cx).is_unlocked();
        let ui_font = self.ui_font_family.clone();

        let modal = cx.new(|cx| {
            SettingsModal::new(
                config,
                schemes,
                mono_fonts,
                all_fonts,
                vault_unlocked,
                ui_font,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &SettingsEvent, window, cx| match event {
                SettingsEvent::Save {
                    config,
                    sync_folder_changed,
                } => {
                    this.config = config.clone();
                    this.overlay = None;
                    this.apply_config_live(window, cx);
                    if *sync_folder_changed {
                        let cfg = this.config.clone();
                        this.sidebar.update(cx, |sb, cx| {
                            sb.reload_from_config(cfg, cx);
                        });
                    }
                    this.focus_active_terminal(window, cx);
                    cx.notify();
                }
                SettingsEvent::SchemesReloaded(new_schemes) => {
                    this.schemes = new_schemes.clone();
                    cx.notify();
                }
                SettingsEvent::ImportSshConfig => {
                    this.import_ssh_config(window, cx);
                }
                SettingsEvent::OpenSetupScreen => {
                    this.show_setup_screen(window, cx);
                }
                SettingsEvent::Close => this.close_overlay(window, cx),
            },
        );
        self.overlay = Some(ActiveOverlay::Settings {
            view: modal,
            _sub: sub,
        });
        cx.notify();
    }

    fn open_sftp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        let Some(ssh_cfg) = self.active_ssh_config(cx) else {
            return;
        };
        self.open_sftp_for_config(ssh_cfg, window, cx);
    }

    fn open_sftp_for_config(
        &mut self,
        ssh_cfg: SshConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
        if self.setup_screen.is_some() {
            return;
        }
        if !self.sidebar.read(cx).is_unlocked() {
            self.open_connection_manager(window, cx);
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

    fn import_ssh_config_into_vault(&mut self, cx: &mut Context<Self>) -> Result<usize, String> {
        if !self.sidebar.read(cx).is_unlocked() {
            return Err("Unlock the vault first to import ~/.ssh/config".to_string());
        }
        let entries = load_default_ssh_config()?;
        if entries.is_empty() {
            return Ok(0);
        }

        let imported = self.sidebar.update(cx, |sb, cx| {
            let existing_keys: HashSet<String> = sb
                .snapshot()
                .hosts
                .iter()
                .map(|h| {
                    format!(
                        "{}:{}:{}",
                        h.hostname.to_lowercase(),
                        h.port,
                        h.name.to_lowercase()
                    )
                })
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
            info!(
                imported,
                "imported hosts from ~/.ssh/config into encrypted vault"
            );
            imported
        });
        Ok(imported)
    }

    fn import_ssh_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            self.open_connection_manager(window, cx);
            return;
        }
        match self.import_ssh_config_into_vault(cx) {
            Ok(_) => {
                self.open_connection_manager(window, cx);
            }
            Err(err) => {
                warn!("~/.ssh/config import skipped: {err}");
            }
        }
    }

    fn execute_palette_command(
        &mut self,
        cmd: PaletteCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match cmd {
            PaletteCommand::NewLocalTab => self.add_local_tab(window, cx),
            PaletteCommand::OpenConnectionManager => self.open_connection_manager(window, cx),
            PaletteCommand::QuickConnectSsh => self.open_quick_connect(None, window, cx),
            PaletteCommand::SplitRight => {
                self.split_active_pane_local(SplitAxis::Vertical, window, cx);
            }
            PaletteCommand::SplitDown => {
                self.split_active_pane_local(SplitAxis::Horizontal, window, cx);
            }
            PaletteCommand::SplitRightSsh => {
                self.open_quick_connect(Some(SplitAxis::Vertical), window, cx);
            }
            PaletteCommand::FocusNextPane => self.cycle_pane(true, window, cx),
            PaletteCommand::FocusPrevPane => self.cycle_pane(false, window, cx),
            PaletteCommand::ClosePane => self.close_active_pane(window, cx),
            PaletteCommand::OpenSettings => self.open_settings(window, cx),
            PaletteCommand::OpenSftp => self.open_sftp(window, cx),
            PaletteCommand::OpenSnippetsAndForwards => self.open_tools(window, cx),
            PaletteCommand::ImportSshConfig => self.import_ssh_config(window, cx),
            PaletteCommand::ToggleSidebar => {
                self.sidebar_open = !self.sidebar_open;
                if self.sidebar_open {
                    self.sidebar.update(cx, |sb, cx| sb.focus_search(window, cx));
                } else {
                    self.focus_active_terminal(window, cx);
                }
                cx.notify();
            }
            PaletteCommand::FindInTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| v.open_search(window, cx));
                }
            }
            PaletteCommand::ClearTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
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
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn has_active_sessions(&self, cx: &App) -> bool {
        let mut active = false;
        for tab in &self.tabs {
            tab.for_each_view(&mut |view| {
                if !view.read(cx).is_exited() {
                    active = true;
                }
            });
            if active {
                return true;
            }
        }
        false
    }

    fn handle_window_should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            return true;
        }
        self.prompt_confirm_quit(false, window, cx);
        false
    }

    fn prompt_confirm_quit(
        &mut self,
        quit_app: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.quit_prompt_open {
            return;
        }
        self.quit_prompt_open = true;

        let rx = window.prompt(
            PromptLevel::Warning,
            "Quit Fjord?",
            Some("All sessions will be closed."),
            &[PromptButton::ok("OK"), PromptButton::cancel("Cancel")],
            cx,
        );

        cx.spawn_in(window, async move |weak, cx| {
            let answer = rx.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                this.quit_prompt_open = false;
                if matches!(answer, Ok(0)) {
                    this.confirmed_close = true;
                    if quit_app {
                        cx.quit();
                    } else {
                        window.remove_window();
                    }
                } else {
                    this.focus_active_terminal(window, cx);
                }
            });
        })
        .detach();
    }

    fn on_quit(&mut self, _: &Quit, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            self.confirmed_close = true;
            cx.quit();
            return;
        }
        self.prompt_confirm_quit(true, window, cx);
    }

    fn close_tab_at(
        &mut self,
        index: usize,
        confirm_if_last: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.tabs.len() {
            return;
        }
        if self.tabs.len() == 1
            && confirm_if_last
            && self.config.confirm_before_quit
            && !self.confirmed_close
            && self.has_active_sessions(cx)
        {
            self.prompt_confirm_quit(false, window, cx);
            return;
        }

        self.tabs.remove(index);

        if self.tabs.is_empty() {
            self.confirmed_close = true;
            window.remove_window();
            return;
        }

        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if index < self.active_tab {
            self.active_tab -= 1;
        }

        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn close_tab_by_id(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(idx) = self.tabs.iter().position(|tab| tab.id == id) {
            self.close_tab_at(idx, true, window, cx);
        }
    }

    fn update_font_size(&mut self, new_size: f32, cx: &mut Context<Self>) {
        let clamped = new_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (clamped - self.font_size).abs() < f32::EPSILON {
            return;
        }
        self.font_size = clamped;
        self.config.font_size = clamped;
        let _ = self.config.save();
        for tab in &self.tabs {
            tab.for_each_view(&mut |view_entity| {
                view_entity.update(cx, |view, cx| {
                    view.set_font_size(clamped, cx);
                });
            });
        }
        cx.notify();
    }

    fn sync_window_title(&self, window: &mut Window, cx: &App) {
        if let Some(view) = self.active_pane_view() {
            let title = view.read(cx).title();
            window.set_window_title(&format!("{title} — Fjord"));
        } else {
            window.set_window_title("Fjord");
        }
    }

    fn ssh_config_for_host(&self, profile: &HostProfile) -> SshConfig {
        let username = profile
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| self.config.default_ssh_user.clone())
            .unwrap_or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".to_string())
            });
        SshConfig {
            host: profile.hostname.clone(),
            port: profile.port,
            username,
            auth: SshAuth::Agent,
            host_key_policy: if self.config.host_key_policy == "strict" {
                HostKeyPolicy::Strict
            } else {
                HostKeyPolicy::TrustOnFirstUse
            },
            term: "xterm-256color".to_string(),
            size: Default::default(),
        }
    }

    fn connect_saved_host(
        &mut self,
        profile: &HostProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let config = self.ssh_config_for_host(profile);
        self.add_ssh_tab(config, window, cx);
    }

    fn resolve_ipc_ssh_config(&self, target: &str, cx: &Context<Self>) -> Result<SshConfig, String> {
        let query = target.trim();
        let snap = self.sidebar.read(cx).snapshot();

        // 1. Match a saved Vault host by name, UUID, `user@hostname`, or hostname.
        if let Some(profile) = snap.hosts.iter().find(|h| {
            h.name.eq_ignore_ascii_case(query)
                || h.id.to_string().eq_ignore_ascii_case(query)
                || h.username
                    .as_deref()
                    .is_some_and(|u| format!("{u}@{}", h.hostname).eq_ignore_ascii_case(query))
                || h.hostname.eq_ignore_ascii_case(query)
        }) {
            return Ok(self.ssh_config_for_host(profile));
        }

        let default_user = self
            .config
            .default_ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // 2. Fall back to `~/.ssh/config` aliases (exact case-insensitive match).
        if let Ok(entries) = load_default_ssh_config()
            && let Some(entry) = entries.into_iter().find(|e| e.alias.eq_ignore_ascii_case(query))
        {
            let username = entry
                .username
                .or_else(|| default_user.map(ToString::to_string))
                .or_else(|| std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok())
                .unwrap_or_else(|| "root".to_string());
            let cfg = SshConfig {
                host: entry.hostname,
                port: entry.port,
                username,
                auth: SshAuth::Agent,
                host_key_policy: if self.config.host_key_policy == "strict" {
                    HostKeyPolicy::Strict
                } else {
                    HostKeyPolicy::TrustOnFirstUse
                },
                term: "xterm-256color".to_string(),
                size: Default::default(),
            };
            cfg.validate()?;
            return Ok(cfg);
        }

        // 3. Direct `user@host[:port]` or hostname target (authenticates via SSH Agent).
        let mut cfg = SshConfig::parse_target(query)?;
        if !query.contains('@')
            && let Some(user) = default_user
        {
            cfg.username = user.to_string();
            cfg.validate()?;
        }
        if self.config.host_key_policy == "strict" {
            cfg.host_key_policy = HostKeyPolicy::Strict;
        }
        Ok(cfg)
    }

    fn handle_ipc_command(
        &mut self,
        cmd: IpcCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.activate(true);
        window.activate_window();

        if self.setup_screen.is_some() {
            warn!("Ignoring IPC command while first-run setup screen is active");
            return;
        }

        match cmd {
            IpcCommand::Focus => {}
            IpcCommand::NewTab { cwd } => {
                self.overlay = None;
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                if cwd.is_some() && dir.is_none() {
                    warn!("IPC `tab` ignored non-existent or invalid working directory");
                }
                self.add_local_tab_in(dir, window, cx);
            }
            IpcCommand::Split { direction, cwd } => {
                self.overlay = None;
                let axis = match direction {
                    SplitDirection::Right => SplitAxis::Vertical,
                    SplitDirection::Down => SplitAxis::Horizontal,
                };
                let dir = cwd.as_deref().and_then(resolve_existing_cwd);
                if cwd.is_some() && dir.is_none() {
                    warn!("IPC `split` ignored non-existent or invalid working directory");
                }
                self.split_active_pane_local_in(axis, dir, window, cx);
            }
            IpcCommand::Ssh { target, split } => {
                self.overlay = None;
                match self.resolve_ipc_ssh_config(&target, cx) {
                    Ok(ssh_cfg) => match split {
                        Some(SplitDirection::Right) => {
                            self.split_active_pane_ssh(SplitAxis::Vertical, ssh_cfg, window, cx);
                        }
                        Some(SplitDirection::Down) => {
                            self.split_active_pane_ssh(SplitAxis::Horizontal, ssh_cfg, window, cx);
                        }
                        None => self.add_ssh_tab(ssh_cfg, window, cx),
                    },
                    Err(err) => {
                        warn!(target = %target, "IPC SSH command failed to resolve target: {err}");
                    }
                }
            }
            IpcCommand::Sftp { target } => match self.resolve_ipc_ssh_config(&target, cx) {
                Ok(ssh_cfg) => self.open_sftp_for_config(ssh_cfg, window, cx),
                Err(err) => {
                    warn!(target = %target, "IPC SFTP command failed to resolve target: {err}");
                }
            },
        }
    }

    fn on_open_connection_manager(
        &mut self,
        _: &OpenConnectionManager,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(self.overlay, Some(ActiveOverlay::ConnectionManager { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_connection_manager(window, cx);
        }
    }

    fn on_new_tab(&mut self, _: &NewTab, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() {
            self.add_local_tab(window, cx);
        }
    }

    fn on_toggle_sidebar(&mut self, _: &ToggleSidebar, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self.sidebar_open = !self.sidebar_open;
        if self.sidebar_open {
            self.sidebar.update(cx, |sb, cx| sb.focus_search(window, cx));
        } else {
            self.focus_active_terminal(window, cx);
        }
        cx.notify();
    }

    fn on_quick_connect(&mut self, _: &QuickConnect, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.overlay, Some(ActiveOverlay::QuickConnect { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_quick_connect(None, window, cx);
        }
    }

    fn on_split_right(&mut self, _: &SplitRight, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.split_active_pane_local(SplitAxis::Vertical, window, cx);
        }
    }

    fn on_split_down(&mut self, _: &SplitDown, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.split_active_pane_local(SplitAxis::Horizontal, window, cx);
        }
    }

    fn on_split_right_ssh(
        &mut self,
        _: &SplitRightSsh,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_none() {
            self.open_quick_connect(Some(SplitAxis::Vertical), window, cx);
        }
    }

    fn on_focus_next_pane(
        &mut self,
        _: &FocusNextPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.cycle_pane(true, window, cx);
        }
    }

    fn on_focus_prev_pane(
        &mut self,
        _: &FocusPrevPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.cycle_pane(false, window, cx);
        }
    }

    fn on_find(&mut self, _: &Find, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none()
            && self.overlay.is_none()
            && let Some(view) = self.active_pane_view()
        {
            view.update(cx, |v, cx| v.open_search(window, cx));
        }
    }

    fn on_close_pane(&mut self, _: &ClosePane, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() {
            self.close_active_pane(window, cx);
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

    fn on_open_settings(&mut self, _: &OpenSettings, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.overlay, Some(ActiveOverlay::Settings { .. })) {
            self.close_overlay(window, cx);
        } else {
            self.open_settings(window, cx);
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
        if self.setup_screen.is_none() {
            // If the active tab has multiple split panes, Cmd+W closes the active pane first.
            if self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.pane_count() > 1)
            {
                self.close_active_pane(window, cx);
            } else {
                self.close_tab_at(self.active_tab, true, window, cx);
            }
        }
    }

    fn on_split_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(drag) = self.split_drag else {
            return;
        };
        if event.pressed_button != Some(MouseButton::Left) {
            self.split_drag = None;
            return;
        }
        let current_pos = match drag.axis {
            SplitAxis::Vertical => f32::from(event.position.x),
            SplitAxis::Horizontal => f32::from(event.position.y),
        };
        let delta = current_pos - drag.start_pos;
        let new_ratio = drag.start_ratio + delta / drag.extent.max(100.0);
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && let Some(root) = tab.root.as_mut()
            && root.set_ratio(drag.split_id, new_ratio)
        {
            cx.notify();
        }
    }

    fn on_split_mouse_up(
        &mut self,
        _event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.split_drag.take().is_some() {
            cx.notify();
        }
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

    fn render_setup_titlebar(&self) -> impl IntoElement {
        let theme = self.theme.clone();
        let bar = div()
            .id("setup-titlebar")
            .window_control_area(WindowControlArea::Drag)
            .flex()
            .items_center()
            .justify_between()
            .w_full()
            .h(px(36.0))
            .bg(theme.chrome_bg)
            .font_family(self.ui_font_family.clone())
            .child(div().w(px(78.0)))
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("Fjord Setup"),
            )
            .child(div().w(px(78.0)));

        #[cfg(target_os = "windows")]
        let bar = bar.child(self.render_windows_controls());

        bar
    }

    #[cfg(target_os = "windows")]
    fn render_windows_controls(&self) -> impl IntoElement {
        let theme = self.theme.clone();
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
            )
    }

    fn render_tab_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let active_idx = self.active_tab;
        let minimal_tabs = theme.minimal_tabs;

        let tab_items: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(idx, tab)| {
                let is_active = idx == active_idx;
                let pane_count = tab.pane_count();
                let (title, is_exited, kind) = if let Some(view_entity) = tab.active_view() {
                    let view_ref = view_entity.read(cx);
                    (view_ref.title(), view_ref.is_exited(), view_ref.kind())
                } else {
                    ("Terminal".into(), false, SessionKind::Local)
                };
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
                    .h(px(tab_theme.tab_height))
                    .min_w(px(110.0))
                    .max_w(px(220.0))
                    .px(px(11.0))
                    .when(!minimal_tabs, |s| s.rounded_t(px(7.0)))
                    .cursor_pointer()
                    .when(is_active && !minimal_tabs, |s| {
                        s.bg(tab_theme.tab_active_bg)
                            .border_t_1()
                            .border_l_1()
                            .border_r_1()
                            .border_color(tab_theme.tab_border)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(is_active && minimal_tabs, |s| {
                        s.bg(tab_theme.tab_active_bg)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(!is_active, |s| {
                        s.text_color(tab_theme.text_secondary)
                            .hover(|h| h.bg(tab_theme.tab_hover_bg).text_color(tab_theme.text_primary))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_tab(idx, window, cx);
                    }))
                    .when(is_active && !minimal_tabs, |s| {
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
                    .when(is_active && minimal_tabs, |s| {
                        s.child(
                            div()
                                .absolute()
                                .bottom(px(0.0))
                                .left(px(0.0))
                                .right(px(0.0))
                                .h(px(2.0))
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
                    .when(pane_count > 1, |el| {
                        el.child(
                            div()
                                .flex_none()
                                .px(px(4.0))
                                .py(px(1.0))
                                .rounded(px(3.5))
                                .bg(tab_theme.chrome_bg)
                                .border_1()
                                .border_color(tab_theme.tab_border)
                                .text_size(px(9.5))
                                .text_color(tab_theme.text_muted)
                                .child(format!("{pane_count}")),
                        )
                    })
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
            .h(px(theme.titlebar_height))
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
                    .mb(px(3.0))
                    .w(px(24.0))
                    .h(px(24.0))
                    .rounded(px(6.0))
                    .text_size(px(15.0))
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
            .child(div().flex_1().h_full());

        #[cfg(target_os = "windows")]
        let titlebar = titlebar.child(self.render_windows_controls());

        titlebar
    }

    #[allow(clippy::too_many_arguments)]
    fn render_pane_node(
        &self,
        node: &PaneNode<PaneEntry>,
        active_pane: Uuid,
        multi_pane: bool,
        avail_w: f32,
        avail_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            PaneNode::Leaf { id, value } => {
                let is_active = *id == active_pane;
                let border_color = if is_active {
                    self.theme.accent
                } else {
                    self.theme.chrome_border
                };
                div()
                    .id(("pane-leaf", id.as_u128() as usize))
                    .size_full()
                    .overflow_hidden()
                    .when(multi_pane, |el| el.border_1().border_color(border_color))
                    .child(value.view.clone())
                    .into_any_element()
            }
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
                let handle_bg = if is_dragging {
                    self.theme.accent
                } else {
                    self.theme.chrome_border
                };
                let hover_bg = self.theme.accent;

                match axis {
                    SplitAxis::Vertical => {
                        let usable_w = (avail_w - SPLITTER_THICKNESS_PX).max(40.0);
                        let first_w = (usable_w * ratio).round().max(20.0);
                        let second_w = (usable_w - first_w).max(20.0);
                        let first_el = self.render_pane_node(
                            first,
                            active_pane,
                            multi_pane,
                            first_w,
                            avail_h,
                            cx,
                        );
                        let second_el = self.render_pane_node(
                            second,
                            active_pane,
                            multi_pane,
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
                                    .flex_none()
                                    .w(px(SPLITTER_THICKNESS_PX))
                                    .h_full()
                                    .bg(self.theme.chrome_bg)
                                    .cursor(CursorStyle::ResizeLeftRight)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(move |h| h.bg(hover_bg))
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
                                    .child(div().w(px(1.0)).h_full().bg(handle_bg)),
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
                            first,
                            active_pane,
                            multi_pane,
                            avail_w,
                            first_h,
                            cx,
                        );
                        let second_el = self.render_pane_node(
                            second,
                            active_pane,
                            multi_pane,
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
                                    .flex_none()
                                    .h(px(SPLITTER_THICKNESS_PX))
                                    .w_full()
                                    .bg(self.theme.chrome_bg)
                                    .cursor(CursorStyle::ResizeUpDown)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(move |h| h.bg(hover_bg))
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
                                    .child(div().h(px(1.0)).w_full().bg(handle_bg)),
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

    fn render_overlay(&self) -> Option<AnyElement> {
        match &self.overlay {
            Some(ActiveOverlay::ConnectionManager { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::QuickConnect { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::CommandPalette { view, .. }) => {
                Some(view.clone().into_any_element())
            }
            Some(ActiveOverlay::Sftp { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::Tools { view, .. }) => Some(view.clone().into_any_element()),
            Some(ActiveOverlay::Settings { view, .. }) => Some(view.clone().into_any_element()),
            None => None,
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_fullscreen = window.is_fullscreen();
        // On macOS, WindowServer draws the native 1px continuous-corner window rim automatically
        // via `sync_native_window_appearance`; draw a clean 1px fallback border on other OSes.
        let draw_manual_border = !cfg!(target_os = "macos") && !is_fullscreen;
        let window_border = self.theme.window_border();

        if let Some(setup) = &self.setup_screen {
            return div()
                .flex()
                .flex_col()
                .size_full()
                .bg(self.theme.chrome_bg)
                .when(draw_manual_border, |el| {
                    el.border_1().border_color(window_border).overflow_hidden()
                })
                .child(self.render_setup_titlebar())
                .child(div().flex_1().w_full().overflow_hidden().child(setup.view.clone()))
                .into_any_element();
        }

        let viewport = window.viewport_size();
        let sidebar_w = if self.sidebar_open {
            SIDEBAR_WIDTH_PX
        } else {
            0.0
        };
        let border_inset = if draw_manual_border { 2.0 } else { 0.0 };
        let pane_avail_w = (f32::from(viewport.width) - sidebar_w - border_inset).max(200.0);
        let pane_avail_h =
            (f32::from(viewport.height) - self.theme.titlebar_height - border_inset).max(120.0);

        let active_pane_tree = self.tabs.get(self.active_tab).and_then(|tab| {
            tab.root.as_ref().map(|root| {
                self.render_pane_node(
                    root,
                    tab.active_pane,
                    tab.pane_count() > 1,
                    pane_avail_w,
                    pane_avail_h,
                    cx,
                )
            })
        });
        let overlay = self.render_overlay();

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(self.theme.terminal_bg)
            .when(draw_manual_border, |el| {
                el.border_1().border_color(window_border).overflow_hidden()
            })
            .on_mouse_move(cx.listener(Self::on_split_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_split_mouse_up))
            .on_action(cx.listener(Self::on_new_tab))
            .on_action(cx.listener(Self::on_open_connection_manager))
            .on_action(cx.listener(Self::on_quick_connect))
            .on_action(cx.listener(Self::on_split_right))
            .on_action(cx.listener(Self::on_split_down))
            .on_action(cx.listener(Self::on_split_right_ssh))
            .on_action(cx.listener(Self::on_focus_next_pane))
            .on_action(cx.listener(Self::on_focus_prev_pane))
            .on_action(cx.listener(Self::on_close_pane))
            .on_action(cx.listener(Self::on_find))
            .on_action(cx.listener(Self::on_open_palette))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(Self::on_open_sftp))
            .on_action(cx.listener(Self::on_open_tools))
            .on_action(cx.listener(Self::on_import_ssh_config))
            .on_action(cx.listener(Self::on_toggle_sidebar))
            .on_action(cx.listener(Self::on_close_tab))
            .on_action(cx.listener(Self::on_quit))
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
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .when(self.sidebar_open, |row| row.child(self.sidebar.clone()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .when_some(active_pane_tree, |container, tree| container.child(tree)),
                    ),
            )
            .when_some(overlay, |root, ov| root.child(ov))
            .into_any_element()
    }
}
