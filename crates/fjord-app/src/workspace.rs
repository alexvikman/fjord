//! Top-level Fjord window workspace: first-run setup screen, integrated titlebar, tab strip,
//! vault sidebar, active terminal, Settings view, and overlays.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fjord_ssh::forward::PortForwardManager;
use fjord_ssh::ssh::{
    HostKeyPolicy, HostKeyPrompt, KeyboardInteractivePrompt, SshAuth, SshConfig,
    set_host_key_prompt_handler, set_keyboard_interactive_handler,
};
use fjord_ssh::ssh_config::{ImportedSshHost, load_default_ssh_config};
use fjord_term::input::OptionAsAlt;
use fjord_term::{ProgressState, TerminalNotification};
use fjord_vault::{
    ConfigLoadNotice, DeviceProfile, HostGroup, HostProfile, LocalAppConfig, VaultStore,
    current_os_id,
};
use gpui::{
    AnyElement, App, Bounds, Context, CursorStyle, Entity, FocusHandle, Focusable, FontWeight,
    KeyDownEvent, ModifiersChangedEvent, MouseButton, MouseMoveEvent, MouseUpEvent, PathBuilder,
    Pixels, PromptButton, PromptLevel, SharedString, Subscription, Task, Window, WindowBounds,
    WindowControlArea, canvas, div, point, prelude::*, px, relative, rgb, rgba,
};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::actions::{
    CheckForUpdates, ClosePane, CloseTab, CloseWindow, EqualizeSplits, ExportScrollback, Find,
    FocusNextPane, FocusPrevPane, ImportSshConfig, MoveTabLeft, MoveTabRight, NewTab, NewWindow,
    NextTab, OpenCommandPalette, OpenConnectionManager, OpenSettings, OpenSftp, OpenTools, PrevTab,
    QuickConnect, Quit, RenameTab, ReopenClosedTab, SelectTab1, SelectTab2, SelectTab3, SelectTab4,
    SelectTab5, SelectTab6, SelectTab7, SelectTab8, SelectTab9, SplitDown, SplitRight,
    SplitRightSsh, ToggleBroadcastInput, TogglePaneZoom, ToggleSidebar, ZoomIn, ZoomOut, ZoomReset,
    bind_keys_with_overrides,
};
use crate::command_palette::{CommandPalette, PaletteCommand, PaletteEvent};
use crate::connection_manager::{ConnectionManagerEvent, ConnectionManagerModal};
use crate::ipc::{
    CommandOrigin, DispatchedCommand, IpcCommand, IpcServerHandle, SplitDirection,
    resolve_existing_cwd,
};
use crate::mfa_modal::{MfaModal, MfaModalEvent};
use crate::native_menu::{self, NativeMenuItem};
use crate::pane_tree::{MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneNode, SplitAxis};
use crate::quick_connect::{QuickConnectEvent, QuickConnectModal};
use crate::security::{set_secure_keyboard_entry, set_window_secure_keyboard_entry};
use crate::session_state::{
    SavedPaneNode, SavedTab, SavedWindowState, mark_app_quitting, parse_saved_app_state_json,
    record_live_window, record_window_closing, resolve_saved_cwd, serialize_live_app_state_json,
    unregister_dropped_window, write_app_state_snapshot,
};
use crate::settings_modal::{SettingsEvent, SettingsModal, SettingsSection};
use crate::setup_screen::{SetupEvent, SetupScreen};
use crate::sftp_modal::{SftpBrowserView, SftpViewEvent};
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::terminal_view::{SessionKind, TerminalFontConfig, TerminalView, TerminalViewEvent};
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{
    ColorScheme, Theme, all_installed_fonts, available_mono_fonts, host_color_hex,
    load_all_color_schemes, resolve_mono_font_family, resolve_startup_mono_font_family,
    resolve_ui_font_family, sync_native_window_appearance,
};
use crate::tools_modal::{ToolsModal, ToolsModalEvent};
use crate::updater::{
    InstallTarget, UpdateChannel, UpdateState, can_self_install_release, check_for_update,
    download_and_install, open_release_url,
};

const DEFAULT_FONT_SIZE: f32 = 12.5;
const MIN_FONT_SIZE: f32 = 8.0;
const MAX_FONT_SIZE: f32 = 32.0;
const SIDEBAR_WIDTH_PX: f32 = 260.0;
const SPLITTER_THICKNESS_PX: f32 = 9.0;
const PANE_CANVAS_PAD_PX: f32 = 9.0;
const PANE_HEADER_HEIGHT_PX: f32 = 33.0;

struct PaneEntry {
    view: Entity<TerminalView>,
    _subscription: Subscription,
}

struct SettingsTabEntry {
    view: Entity<SettingsModal>,
    _sub: Subscription,
}

struct SftpTabEntry {
    view: Entity<SftpBrowserView>,
    _sub: Subscription,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMenuSubmenu {
    File,
    Connections,
    Terminal,
}

struct Tab {
    id: Uuid,
    root: Option<PaneNode<PaneEntry>>,
    settings: Option<SettingsTabEntry>,
    sftp: Option<SftpTabEntry>,
    active_pane: Uuid,
    custom_title: Option<String>,
    color_tag: Option<String>,
    zoomed_pane: Option<Uuid>,
    broadcast_input: bool,
    has_bell: bool,
    has_activity: bool,
    finished_command: Option<Option<i32>>,
    progress: ProgressState,
}

/// Hover tooltip rendered when resting the pointer over a tab in the titlebar.
struct TabTooltip {
    title: String,
    cwd: Option<String>,
    status: Option<String>,
    theme: Theme,
    ui_font_family: SharedString,
}

impl Render for TabTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .font_family(self.ui_font_family.clone())
            .max_w(px(480.0))
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(6.0))
            .bg(self.theme.tab_active_bg)
            .border_1()
            .border_color(self.theme.chrome_border)
            .shadow_md()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(self.theme.text_primary)
                    .child(self.title.clone()),
            )
            .when_some(self.cwd.clone(), |el, cwd| {
                el.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(self.theme.text_muted)
                        .child(cwd),
                )
            })
            .when_some(self.status.clone(), |el, status| {
                el.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(self.theme.accent)
                        .child(status),
                )
            })
    }
}

/// Compact hover tooltip for icon buttons and status indicators.
struct ActionTooltip {
    label: SharedString,
    shortcut: Option<SharedString>,
    theme: Theme,
    ui_font_family: SharedString,
}

impl Render for ActionTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .font_family(self.ui_font_family.clone())
            .px(px(8.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(self.theme.tab_active_bg)
            .border_1()
            .border_color(self.theme.chrome_border)
            .shadow_md()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(self.theme.text_primary)
                    .whitespace_nowrap()
                    .child(self.label.clone()),
            )
            .when_some(self.shortcut.clone(), |el, key| {
                el.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(self.theme.text_muted)
                        .whitespace_nowrap()
                        .child(key),
                )
            })
    }
}

fn action_tooltip(
    label: impl Into<SharedString>,
    shortcut: Option<impl Into<SharedString>>,
    theme: Theme,
    ui_font_family: SharedString,
) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView {
    let label = label.into();
    let shortcut = shortcut.map(Into::into);
    move |_window, cx| {
        let label = label.clone();
        let shortcut = shortcut.clone();
        let theme = theme.clone();
        let ui_font_family = ui_font_family.clone();
        cx.new(move |_| ActionTooltip {
            label,
            shortcut,
            theme,
            ui_font_family,
        })
        .into()
    }
}

impl Tab {
    fn is_settings(&self) -> bool {
        self.settings.is_some()
    }

    fn is_sftp(&self) -> bool {
        self.sftp.is_some()
    }

    fn is_special(&self) -> bool {
        self.is_settings() || self.is_sftp()
    }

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

struct ActiveMfa {
    view: Entity<MfaModal>,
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
    Tools {
        view: Entity<ToolsModal>,
        _sub: Subscription,
    },
}

/// Main window view hosting the first-run setup screen, tab bar, vault sidebar, terminals, and modals.
pub struct Workspace {
    config: LocalAppConfig,
    config_notice: Option<ConfigLoadNotice>,
    schemes: Vec<ColorScheme>,
    theme: Theme,
    mono_font_family: SharedString,
    ui_font_family: SharedString,
    font_size: f32,
    tabs: Vec<Tab>,
    closed_local_tabs: Vec<SavedTab>,
    active_tab: usize,
    show_tab_numbers: bool,
    sidebar: Entity<VaultSidebar>,
    _sidebar_subscription: Subscription,
    sidebar_open: bool,
    forwards: Arc<PortForwardManager>,
    setup_screen: Option<ActiveSetup>,
    overlay: Option<ActiveOverlay>,
    mfa_modal: Option<ActiveMfa>,
    app_menu_open: bool,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    app_menu_submenu: Option<AppMenuSubmenu>,
    tab_context_menu: Option<(Uuid, gpui::Point<Pixels>)>,
    _tab_menu_task: Option<Task<()>>,
    split_drag: Option<SplitDrag>,
    quick_connect_split: Option<SplitAxis>,
    quit_prompt_open: bool,
    confirmed_close: bool,
    renaming_tab: Option<(Uuid, TextFieldState)>,
    rename_focus_handle: FocusHandle,
    dragging_tab: Option<Uuid>,
    last_notification_at: Option<Instant>,
    last_activity: Instant,
    update_state: UpdateState,
    _update_task: Option<Task<()>>,
    _export_task: Option<Task<()>>,
    _ipc_server: Option<IpcServerHandle>,
    _ipc_task: Task<()>,
    _host_key_task: Task<()>,
    _mfa_task: Task<()>,
    _auto_lock_task: Task<()>,
    window_id: Uuid,
    window_secure_id: u64,
    _activation_subscription: Subscription,
    _bounds_subscription: Subscription,
    last_valid_window_bounds: Option<WindowBounds>,
    last_display_uuid: Option<String>,
    _save_state_task: Option<Task<()>>,
    last_device_backup_at: Option<Instant>,
}

impl Drop for Workspace {
    fn drop(&mut self) {
        set_window_secure_keyboard_entry(self.window_secure_id, false);
        unregister_dropped_window(self.window_id);
    }
}

impl Workspace {
    pub fn new(
        window: &mut Window,
        initial_command: Option<DispatchedCommand>,
        ipc_rx: async_channel::Receiver<DispatchedCommand>,
        ipc_server: Option<IpcServerHandle>,
        saved_session: Option<SavedWindowState>,
        cx: &mut Context<Self>,
    ) -> Self {
        let load_res = LocalAppConfig::load_with_report();
        let config = load_res.config;
        let config_notice = match load_res.notice {
            Some(ConfigLoadNotice::Migrated { .. }) => None,
            other => other,
        };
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
                    this.sync_settings_from_vault(window, cx);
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

        // Interactive SSH host-key verification prompt channel (replaces silent TOFU).
        let (hk_tx, hk_rx) = async_channel::bounded::<HostKeyPrompt>(8);
        set_host_key_prompt_handler(Some(Arc::new(move |prompt| {
            if hk_tx.try_send(prompt).is_err() {
                warn!("SSH host key prompt queue full; rejecting connection");
            }
        })));
        let host_key_task = window.spawn(cx, async move |cx| {
            while let Ok(prompt) = hk_rx.recv().await {
                let target = if prompt.port == 22 {
                    prompt.host.clone()
                } else {
                    format!("{}:{}", prompt.host, prompt.port)
                };
                let detail = format!(
                    "The authenticity of host `{target}` cannot be established.\n\n\
                     Key type: {}\n\
                     Fingerprint: {}\n\n\
                     Trust this host key and add it to ~/.ssh/known_hosts?",
                    prompt.algorithm, prompt.fingerprint
                );
                let answer_rx = cx
                    .update(|window, cx| {
                        cx.activate(true);
                        window.activate_window();
                        window.prompt(
                            PromptLevel::Warning,
                            "Trust new SSH host key?",
                            Some(&detail),
                            &[
                                PromptButton::ok("Trust & Save"),
                                PromptButton::cancel("Reject"),
                            ],
                            cx,
                        )
                    })
                    .ok();
                let accepted = match answer_rx {
                    Some(rx) => matches!(rx.await, Ok(0)),
                    None => false,
                };
                prompt.respond(accepted);
            }
        });

        // Interactive SSH MFA / PAM (`keyboard-interactive`, RFC 4256) challenge channel.
        let (mfa_tx, mfa_rx) = async_channel::bounded::<KeyboardInteractivePrompt>(8);
        set_keyboard_interactive_handler(Some(Arc::new(move |prompt| {
            if mfa_tx.try_send(prompt).is_err() {
                warn!("SSH keyboard-interactive prompt queue full; rejecting challenge");
            }
        })));
        let weak_mfa = cx.entity().downgrade();
        let mfa_task = window.spawn(cx, async move |cx| {
            while let Ok(prompt) = mfa_rx.recv().await {
                let opened = cx
                    .update(|window, cx| {
                        let Some(entity) = weak_mfa.upgrade() else {
                            return false;
                        };
                        cx.activate(true);
                        window.activate_window();
                        entity.update(cx, |this, cx| {
                            this.show_mfa_prompt(prompt, window, cx);
                        });
                        true
                    })
                    .unwrap_or(false);
                if !opened {
                    break;
                }
            }
        });

        // Idle auto-lock background check every 30s.
        let weak_lock = cx.entity().downgrade();
        let auto_lock_task = cx.spawn(async move |_weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(30))
                    .await;
                let keep = cx
                    .update(|cx| {
                        let Some(entity) = weak_lock.upgrade() else {
                            return false;
                        };
                        entity.update(cx, |this, cx| {
                            this.check_vault_auto_lock(cx);
                        });
                        true
                    });
                if !keep {
                    break;
                }
            }
        });

        let activation_subscription =
            cx.observe_window_activation(window, |this, window, cx| {
                this.sync_secure_keyboard_entry(window, cx);
                let active = window.is_window_active();
                if !active && this.show_tab_numbers {
                    this.show_tab_numbers = false;
                    cx.notify();
                }
                if let Some(tab) = this.tabs.get_mut(this.active_tab) {
                    if active
                        && (tab.has_bell || tab.has_activity || tab.finished_command.is_some())
                    {
                        tab.has_bell = false;
                        tab.has_activity = false;
                        tab.finished_command = None;
                        cx.notify();
                    }
                    tab.for_each_view(&mut |view| {
                        view.update(cx, |v, cx| v.sync_window_focus(active, window, cx));
                    });
                }
            });

        let bounds_subscription = cx.observe_window_bounds(window, |this, window, cx| {
            this.record_window_bounds(window, cx);
            this.schedule_persist_window_state(window, cx);
        });

        let initial_wb = window.window_bounds();
        let last_valid_window_bounds = window_bounds_are_sane(initial_wb).then_some(initial_wb);
        let last_display_uuid = window
            .display(cx)
            .and_then(|d| d.uuid().ok())
            .map(|u| u.to_string());

        let mut workspace = Self {
            config,
            config_notice,
            schemes,
            theme,
            mono_font_family,
            ui_font_family,
            font_size,
            tabs: Vec::new(),
            closed_local_tabs: Vec::new(),
            active_tab: 0,
            show_tab_numbers: false,
            sidebar,
            _sidebar_subscription: sidebar_subscription,
            sidebar_open: false,
            forwards: Arc::new(PortForwardManager::new()),
            setup_screen: None,
            overlay: None,
            mfa_modal: None,
            app_menu_open: false,
            app_menu_submenu: None,
            tab_context_menu: None,
            _tab_menu_task: None,
            split_drag: None,
            quick_connect_split: None,
            quit_prompt_open: false,
            confirmed_close: false,
            renaming_tab: None,
            rename_focus_handle: cx.focus_handle(),
            dragging_tab: None,
            last_notification_at: None,
            last_activity: Instant::now(),
            update_state: UpdateState::Idle,
            _update_task: None,
            _export_task: None,
            _ipc_server: ipc_server,
            _ipc_task: ipc_task,
            _host_key_task: host_key_task,
            _mfa_task: mfa_task,
            _auto_lock_task: auto_lock_task,
            window_id: Uuid::new_v4(),
            window_secure_id: Uuid::new_v4().as_u128() as u64,
            _activation_subscription: activation_subscription,
            _bounds_subscription: bounds_subscription,
            last_valid_window_bounds,
            last_display_uuid,
            _save_state_task: None,
            last_device_backup_at: None,
        };

        let weak_self = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let Some(entity) = weak_self.upgrade() else {
                return true;
            };
            entity.update(cx, |this, cx| this.handle_window_should_close(window, cx))
        });

        sync_native_window_appearance(window, workspace.theme.is_ui_dark());
        workspace.sync_secure_keyboard_entry(window, cx);
        workspace.sync_settings_from_vault(window, cx);

        if needs_setup {
            workspace.show_setup_screen(window, cx);
        } else if let Some(cmd) = initial_command {
            if workspace.config.restore_session_on_startup
                && let Some(saved) = saved_session
                && !saved.tabs.is_empty()
            {
                workspace.restore_saved_session(saved, window, cx);
            }
            let opens_primary_tab = cmd.origin == CommandOrigin::Cli
                && matches!(
                    cmd.command,
                    IpcCommand::NewTab { .. } | IpcCommand::Ssh { split: None, .. }
                );
            if workspace.tabs.is_empty() && !opens_primary_tab {
                workspace.add_local_tab(window, cx);
            }
            workspace.handle_ipc_command(cmd, window, cx);
            if workspace.tabs.is_empty() {
                workspace.add_local_tab(window, cx);
            }
        } else {
            let restored = if workspace.config.restore_session_on_startup
                && let Some(saved) = saved_session
                && !saved.tabs.is_empty()
            {
                workspace.restore_saved_session(saved, window, cx)
            } else {
                false
            };
            if !restored {
                workspace.add_local_tab(window, cx);
            }
        }

        if !needs_setup {
            workspace.persist_live_window_state(window, cx);
        }

        if workspace.config.auto_check_updates {
            let channel = UpdateChannel::from_name(&workspace.config.update_channel);
            workspace.start_update_check(channel, true, window, cx);
        }

        workspace
    }

    fn record_window_bounds(&mut self, window: &Window, cx: &App) {
        let wb = window.window_bounds();
        if window_bounds_are_sane(wb) {
            self.last_valid_window_bounds = Some(wb);
        }
        if let Some(uuid) = window
            .display(cx)
            .and_then(|d| d.uuid().ok())
            .map(|u| u.to_string())
        {
            self.last_display_uuid = Some(uuid);
        }
    }

    fn capture_window_state(&self, window: &Window, cx: &App) -> Option<SavedWindowState> {
        let current = window.window_bounds();
        let bounds = if window_bounds_are_sane(current) {
            current
        } else {
            self.last_valid_window_bounds?
        };
        let display_uuid = window
            .display(cx)
            .and_then(|d| d.uuid().ok())
            .map(|u| u.to_string())
            .or_else(|| self.last_display_uuid.clone());

        let mut saved_tabs = Vec::new();
        let mut saved_active_tab = 0usize;
        let saved_sidebar_open = self.config.restore_session_on_startup && self.sidebar_open;

        if self.config.restore_session_on_startup {
            for (idx, tab) in self.tabs.iter().enumerate() {
                if tab.is_special() {
                    continue;
                }
                let Some(root) = tab.root.as_ref() else {
                    continue;
                };
                let mut leaf_counter = 0usize;
                let mut active_leaf_idx = None;
                let mut zoomed_leaf_idx = None;
                let Some(saved_root) = capture_pane_node(
                    root,
                    tab.active_pane,
                    tab.zoomed_pane,
                    &mut leaf_counter,
                    &mut active_leaf_idx,
                    &mut zoomed_leaf_idx,
                    cx,
                ) else {
                    continue;
                };
                if idx == self.active_tab {
                    saved_active_tab = saved_tabs.len();
                }
                saved_tabs.push(SavedTab {
                    custom_title: tab.custom_title.clone(),
                    color_tag: tab.color_tag.clone(),
                    active_pane_index: active_leaf_idx.unwrap_or(0),
                    zoomed_pane_index: if saved_root.pane_count() > 1 {
                        zoomed_leaf_idx
                    } else {
                        None
                    },
                    root: saved_root,
                });
            }
        }

        Some(SavedWindowState::from_window_bounds(
            display_uuid,
            bounds,
            saved_sidebar_open,
            saved_active_tab,
            saved_tabs,
        ))
    }

    fn backup_device_profile(&mut self, force: bool, cx: &mut Context<Self>) {
        if !self.sidebar.read(cx).is_unlocked() {
            return;
        }
        if !force
            && self
                .last_device_backup_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        let window_state_json = serialize_live_app_state_json();
        let profile = DeviceProfile {
            id: self.config.device_id,
            name: self.config.device_name.clone(),
            os: current_os_id().to_string(),
            window_state_json,
            updated_at: 0,
            deleted: false,
        };
        let saved = self
            .sidebar
            .update(cx, |sb, cx| sb.save_device_profile(profile, cx));
        if saved {
            self.last_device_backup_at = Some(Instant::now());
        }
    }

    fn persist_live_window_state(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self._save_state_task = None;
        self.record_window_bounds(window, cx);
        if let Some(state) = self.capture_window_state(window, cx) {
            record_live_window(self.window_id, state);
            self.backup_device_profile(false, cx);
        }
    }

    fn persist_closing_window_state(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self._save_state_task = None;
        self.record_window_bounds(window, cx);
        let final_state = self.capture_window_state(window, cx);
        record_window_closing(self.window_id, final_state);
        self.backup_device_profile(true, cx);
    }

    fn schedule_persist_window_state(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        self.record_window_bounds(window, cx);
        let weak = cx.entity().downgrade();
        let task = window.spawn(cx, async move |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let _ = cx.update(|window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.persist_live_window_state(window, cx);
                    });
                }
            });
        });
        self._save_state_task = Some(task);
    }

    fn restore_saved_session(
        &mut self,
        saved: SavedWindowState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut restored_any = false;
        for saved_tab in saved.tabs {
            let tab_id = Uuid::new_v4();
            let Some(root) = self.restore_pane_node(tab_id, &saved_tab.root, window, cx) else {
                continue;
            };
            let leaves = root.leaf_ids();
            let active_pane = leaves
                .get(saved_tab.active_pane_index)
                .copied()
                .unwrap_or_else(|| root.first_leaf_id());
            let zoomed_pane = if leaves.len() > 1 {
                saved_tab
                    .zoomed_pane_index
                    .and_then(|idx| leaves.get(idx).copied())
            } else {
                None
            };
            self.tabs.push(Tab {
                id: tab_id,
                root: Some(root),
                settings: None,
                sftp: None,
                active_pane,
                custom_title: saved_tab.custom_title,
                color_tag: saved_tab.color_tag,
                zoomed_pane,
                broadcast_input: false,
                has_bell: false,
                has_activity: false,
                finished_command: None,
                progress: ProgressState::None,
            });
            restored_any = true;
        }

        if !restored_any {
            return false;
        }

        self.sidebar_open = saved.sidebar_open;
        self.active_tab = saved.active_tab.min(self.tabs.len() - 1);
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.sync_secure_keyboard_entry(window, cx);
        cx.notify();
        true
    }

    fn restore_pane_node(
        &mut self,
        tab_id: Uuid,
        node: &SavedPaneNode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<PaneNode<PaneEntry>> {
        match node {
            SavedPaneNode::Leaf { cwd } => {
                let working_dir = resolve_saved_cwd(cwd.as_deref());
                let font_config = self.current_font_config();
                let theme = self.theme.clone();
                let cursor_style = self.config.cursor_style.clone();
                let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
                match TerminalView::spawn_local_entity(
                    font_config,
                    theme,
                    &cursor_style,
                    scrollback,
                    working_dir,
                    cx,
                ) {
                    Ok(created) => {
                        let pane_id = created.read(cx).id();
                        let confirm_paste = self.config.confirm_multiline_paste;
                        let copy_on_select = self.config.copy_on_select;
                        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
                        created.update(cx, |v, _| {
                            v.set_confirm_multiline_paste(confirm_paste);
                            v.set_copy_on_select(copy_on_select);
                            v.set_option_as_alt(option_as_alt);
                        });
                        let sub = self.subscribe_pane(tab_id, pane_id, &created, window, cx);
                        Some(PaneNode::new_leaf(
                            pane_id,
                            PaneEntry {
                                view: created,
                                _subscription: sub,
                            },
                        ))
                    }
                    Err(err) => {
                        error!("failed to restore local PTY pane: {err}");
                        None
                    }
                }
            }
            SavedPaneNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let first_node = self.restore_pane_node(tab_id, first, window, cx);
                let second_node = self.restore_pane_node(tab_id, second, window, cx);
                match (first_node, second_node) {
                    (Some(f), Some(s)) => Some(PaneNode::Split {
                        split_id: Uuid::new_v4(),
                        axis: (*axis).into(),
                        ratio: ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO),
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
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
                    this.config = (**config).clone();
                    this.setup_screen = None;
                    this.apply_config_live(window, cx);
                    this.sidebar.update(cx, |sb, cx| {
                        sb.reload_from_config((**config).clone(), cx);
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
        self.sync_secure_keyboard_entry(window, cx);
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

    fn push_vault_settings(&mut self, cx: &mut Context<Self>) {
        let global_payload = self.config.to_vault_settings();
        let os_payload = self.config.to_os_profile();
        let (saved_global, saved_os) = self.sidebar.update(cx, |sb, cx| {
            let g = sb.save_vault_settings(global_payload, cx);
            let o = sb.save_os_profile(os_payload, cx);
            (g, o)
        });
        let mut changed = false;
        if let Some(ts) = saved_global {
            self.config.last_synced_settings_at = ts;
            changed = true;
        }
        if let Some(ts) = saved_os {
            self.config.last_synced_os_at = ts;
            changed = true;
        }
        if changed {
            let _ = self.config.save();
        }
    }

    /// Pull newer synced global (`settings.fjord`) and per-OS (`os/<os>.fjord`) preferences from
    /// an unlocked vault, backfill missing OS/extended profiles once, and ensure this device is
    /// registered under `devices/<device-id>.fjord`.
    fn sync_settings_from_vault(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (unlocked, vs, os_prof, has_own_device) = {
            let sb = self.sidebar.read(cx);
            let snap = sb.snapshot();
            let own = snap.devices.iter().any(|d| d.id == self.config.device_id);
            (
                sb.is_unlocked(),
                snap.settings.clone(),
                snap.os_profile.clone(),
                own,
            )
        };
        if !unlocked {
            return;
        }
        let needs_global_backfill = self.config.needs_sftp_prefs_backfill(&vs);
        let needs_os_backfill = os_prof.is_none();
        let pulled_global = self.config.merge_vault_settings(&vs);
        let pulled_os = os_prof
            .as_ref()
            .is_some_and(|p| self.config.merge_os_profile(p));

        if needs_global_backfill || needs_os_backfill {
            self.push_vault_settings(cx);
        }
        if !has_own_device {
            self.backup_device_profile(true, cx);
        }
        if pulled_global || pulled_os {
            let _ = self.config.save();
            if pulled_os {
                bind_keys_with_overrides(cx, &self.config.keybindings);
            }
            self.apply_config_to_views(window, cx);
        }
    }

    fn restore_device_session(&mut self, device_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let maybe_json = {
            let sb = self.sidebar.read(cx);
            sb.snapshot()
                .devices
                .iter()
                .find(|d| d.id == device_id && d.os == current_os_id())
                .and_then(|d| d.window_state_json.clone())
        };
        let Some(json) = maybe_json else {
            return;
        };
        let Some(app_state) = parse_saved_app_state_json(&json) else {
            return;
        };
        if app_state.windows.is_empty() {
            return;
        }
        write_app_state_snapshot(app_state.clone());
        let before_count = self.tabs.len();
        let mut restored_any = false;
        for saved_win in app_state.windows {
            if self.restore_saved_session(saved_win, window, cx) {
                restored_any = true;
            }
        }
        if restored_any {
            self.close_settings_tab(false, window, cx);
            if before_count < self.tabs.len() {
                self.select_tab(before_count, window, cx);
            }
            self.schedule_persist_window_state(window, cx);
        }
    }

    fn apply_config_live(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_config_to_views(window, cx);
        self.push_vault_settings(cx);
    }

    fn apply_config_to_views(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme = Theme::compose(
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        sync_native_window_appearance(window, self.theme.is_ui_dark());
        self.font_size = self.config.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.mono_font_family =
            resolve_mono_font_family(window, self.config.font_family.as_deref()).into();

        let new_theme = self.theme.clone();
        let new_font_cfg = self.current_font_config();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback_lines = self.config.scrollback_lines.clamp(500, 100_000);

        self.sidebar.update(cx, |sb, cx| {
            sb.set_theme(new_theme.clone(), cx);
        });

        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
        let copy_on_select = self.config.copy_on_select;
        let sftp_theme = Theme::resolve_surface(
            self.config.sftp_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let settings_theme = Theme::resolve_surface(
            self.config.settings_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        if let Some(ActiveOverlay::ConnectionManager { view, .. }) = &self.overlay {
            view.update(cx, |modal, cx| modal.set_theme(settings_theme.clone(), cx));
        }
        let sftp_prefs = self.config.sftp_view_prefs();
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp {
                sftp.view.update(cx, |view, cx| {
                    view.set_theme(sftp_theme.clone(), cx);
                    view.set_prefs(sftp_prefs.clone(), cx);
                });
            }
            tab.for_each_view(&mut |view_entity| {
                view_entity.update(cx, |view, cx| {
                    view.set_theme(new_theme.clone(), cx);
                    view.set_font_config(new_font_cfg.clone(), cx);
                    view.set_scrollback_lines(scrollback_lines);
                    view.set_cursor_style(&cursor_style, cx);
                    view.set_confirm_multiline_paste(self.config.confirm_multiline_paste);
                    view.set_copy_on_select(copy_on_select);
                    view.set_option_as_alt(option_as_alt);
                });
            });
        }
        self.sync_secure_keyboard_entry(window, cx);
        cx.notify();
    }

    fn apply_theme_preview(
        &mut self,
        ui_theme_id: &str,
        color_scheme_id: &str,
        sftp_theme_id: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let new_theme = Theme::compose(ui_theme_id, color_scheme_id, &self.schemes);
        let sftp_theme =
            Theme::resolve_surface(sftp_theme_id, ui_theme_id, color_scheme_id, &self.schemes);
        self.theme = new_theme.clone();
        sync_native_window_appearance(window, self.theme.is_ui_dark());
        self.sidebar.update(cx, |sb, cx| {
            sb.set_theme(new_theme.clone(), cx);
        });
        for tab in &self.tabs {
            if let Some(sftp) = &tab.sftp {
                sftp.view
                    .update(cx, |view, cx| view.set_theme(sftp_theme.clone(), cx));
            }
            tab.for_each_view(&mut |view_entity| {
                view_entity.update(cx, |view, cx| {
                    view.set_theme(new_theme.clone(), cx);
                });
            });
        }
        cx.notify();
    }

    fn sync_secure_keyboard_entry(&self, window: &Window, cx: &App) {
        if !window.is_window_active() {
            set_window_secure_keyboard_entry(self.window_secure_id, false);
            return;
        }
        let vault_unlocked = self.sidebar.read(cx).is_unlocked();
        let sensitive_overlay = self.setup_screen.is_some()
            || self.mfa_modal.is_some()
            || (self.sidebar_open && !vault_unlocked)
            || matches!(
                self.overlay,
                Some(ActiveOverlay::QuickConnect { .. })
            )
            || (matches!(self.overlay, Some(ActiveOverlay::ConnectionManager { .. }))
                && !vault_unlocked);
        set_window_secure_keyboard_entry(
            self.window_secure_id,
            self.config.secure_keyboard_entry || sensitive_overlay,
        );
    }

    fn show_mfa_prompt(
        &mut self,
        prompt: KeyboardInteractivePrompt,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let theme = self.theme.clone();
        let ui_font = self.ui_font_family.clone();
        let view = cx.new(|cx| MfaModal::new(theme, ui_font, prompt, window, cx));
        let sub = cx.subscribe_in(&view, window, |this, _view, event: &MfaModalEvent, window, cx| {
            match event {
                MfaModalEvent::Closed => {
                    this.mfa_modal = None;
                    this.focus_active_terminal(window, cx);
                    cx.notify();
                }
            }
        });
        self.mfa_modal = Some(ActiveMfa { view, _sub: sub });
        cx.notify();
    }

    fn check_vault_auto_lock(&mut self, cx: &mut Context<Self>) {
        let mins = self.config.vault_auto_lock_mins;
        if mins == 0 || !self.sidebar.read(cx).is_unlocked() {
            return;
        }
        if self.last_activity.elapsed() >= Duration::from_secs(u64::from(mins) * 60) {
            info!(
                idle_mins = mins,
                "Auto-locking encrypted vault after inactivity timeout"
            );
            self.sidebar.update(cx, |sb, cx| sb.lock_vault(cx));
            cx.notify();
        }
    }

    fn active_pane_view(&self) -> Option<Entity<TerminalView>> {
        self.tabs
            .get(self.active_tab)
            .and_then(|tab| tab.active_view().cloned())
    }

    fn focus_active_terminal(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(settings) = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.settings.as_ref())
        {
            settings.view.read(cx).focus_handle(cx).focus(window, cx);
        } else if let Some(sftp) = self
            .tabs
            .get(self.active_tab)
            .and_then(|tab| tab.sftp.as_ref())
        {
            sftp.view.read(cx).focus_handle(cx).focus(window, cx);
        } else if let Some(view) = self.active_pane_view() {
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
                    this.schedule_persist_window_state(window, cx);
                    cx.notify();
                }
                TerminalViewEvent::RequestClose => {
                    this.close_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::RequestReconnect => {
                    this.reconnect_pane_by_id(tab_id, pane_id, window, cx);
                }
                TerminalViewEvent::RequestExportScrollback => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.export_active_scrollback(window, cx);
                }
                TerminalViewEvent::SplitRight => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Vertical, window, cx);
                }
                TerminalViewEvent::SplitDown => {
                    this.focus_pane_by_id(tab_id, pane_id, window, cx);
                    this.split_active_pane_local(SplitAxis::Horizontal, window, cx);
                }
                TerminalViewEvent::Bell => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                    {
                        this.tabs[tab_idx].has_bell = true;
                        cx.notify();
                    }
                }
                TerminalViewEvent::Activity => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                        && !this.tabs[tab_idx].has_activity
                    {
                        this.tabs[tab_idx].has_activity = true;
                        if this.config.highlight_tab_activity {
                            cx.notify();
                        }
                    }
                }
                TerminalViewEvent::CommandFinished {
                    exit_code,
                    duration_secs,
                } => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                        && (*duration_secs >= 3 || exit_code.is_some_and(|c| c != 0))
                    {
                        this.tabs[tab_idx].finished_command = Some(*exit_code);
                        if this.config.highlight_tab_activity {
                            cx.notify();
                        }
                    }
                }
                TerminalViewEvent::ProgressChanged(progress) => {
                    if let Some(tab) = this.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.progress = *progress;
                        cx.notify();
                    }
                }
                TerminalViewEvent::Notification(note) => {
                    if let Some(tab_idx) = this.tabs.iter().position(|t| t.id == tab_id)
                        && tab_idx != this.active_tab
                    {
                        this.tabs[tab_idx].has_bell = true;
                        cx.notify();
                    }
                    this.handle_terminal_notification(note, window);
                }
                TerminalViewEvent::BroadcastBytes(bytes) => {
                    this.forward_broadcast_bytes(tab_id, pane_id, bytes, cx);
                }
                TerminalViewEvent::BroadcastPaste(text) => {
                    this.forward_broadcast_paste(tab_id, pane_id, text, cx);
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
            self.config
                .open_new_tab_in_cwd
                .then(|| {
                    self.active_pane_view()
                        .and_then(|v| v.read(cx).current_working_dir())
                })
                .flatten()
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

    fn add_ssh_tab(&mut self, config: SshConfig, window: &mut Window, cx: &mut Context<Self>) {
        self.add_ssh_tab_styled(config, None, None, window, cx);
    }

    fn add_ssh_tab_styled(
        &mut self,
        mut config: SshConfig,
        custom_title: Option<String>,
        color_tag: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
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
            Ok(created) => self.register_tab_styled(created, custom_title, color_tag, window, cx),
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
        self.register_tab_styled(created, None, None, window, cx);
    }

    fn register_tab_styled(
        &mut self,
        created: Entity<TerminalView>,
        custom_title: Option<String>,
        color_tag: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = Uuid::new_v4();
        let pane_id = created.read(cx).id();
        let confirm_paste = self.config.confirm_multiline_paste;
        let copy_on_select = self.config.copy_on_select;
        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
        created.update(cx, |v, _| {
            v.set_confirm_multiline_paste(confirm_paste);
            v.set_copy_on_select(copy_on_select);
            v.set_option_as_alt(option_as_alt);
        });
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
            settings: None,
            sftp: None,
            active_pane: pane_id,
            custom_title,
            color_tag,
            zoomed_pane: None,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            finished_command: None,
            progress: ProgressState::None,
        });
        self.active_tab = self.tabs.len() - 1;
        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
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
        if self.tabs.is_empty()
            || self.tabs.get(self.active_tab).is_some_and(Tab::is_special)
        {
            self.add_local_tab_in(explicit_cwd, window, cx);
            return;
        }
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);
        let working_dir = explicit_cwd.or_else(|| {
            self.config
                .open_new_tab_in_cwd
                .then(|| {
                    self.active_pane_view()
                        .and_then(|v| v.read(cx).current_working_dir())
                })
                .flatten()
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
        if self.tabs.is_empty()
            || self.tabs.get(self.active_tab).is_some_and(Tab::is_special)
        {
            self.add_ssh_tab(config, window, cx);
            return;
        }
        if self.config.host_key_policy == "strict" {
            config.host_key_policy = HostKeyPolicy::Strict;
        }
        config.keepalive_interval_secs = self.config.ssh_keepalive_secs;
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
        let confirm_paste = self.config.confirm_multiline_paste;
        let copy_on_select = self.config.copy_on_select;
        let option_as_alt = OptionAsAlt::from_config(&self.config.option_as_alt);
        created.update(cx, |v, _| {
            v.set_confirm_multiline_paste(confirm_paste);
            v.set_copy_on_select(copy_on_select);
            v.set_option_as_alt(option_as_alt);
        });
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
                // Unzoom when opening a new split so the newly created pane is visible.
                tab.zoomed_pane = None;
                let broadcast = tab.broadcast_input;
                created.update(cx, |view, _| view.set_broadcast_enabled(broadcast));
            }
        }

        created.update(cx, |view, cx| view.focus(window, cx));
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    fn focus_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tab_context_menu.take().is_some() {
            cx.notify();
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let changed = self.active_tab != tab_idx || self.tabs[tab_idx].active_pane != pane_id;
        self.active_tab = tab_idx;
        self.tabs[tab_idx].active_pane = pane_id;
        if changed {
            self.sync_window_title(window, cx);
            self.schedule_persist_window_state(window, cx);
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
            self.schedule_persist_window_state(window, cx);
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
                let remaining_count = new_root.pane_count();
                tab.root = Some(new_root);
                tab.active_pane = focus_id;
                if tab.zoomed_pane == Some(pane_id) || remaining_count <= 1 {
                    tab.zoomed_pane = None;
                }
                if remaining_count <= 1 && tab.broadcast_input {
                    tab.broadcast_input = false;
                    tab.for_each_view(&mut |v| {
                        v.update(cx, |view, _| view.set_broadcast_enabled(false));
                    });
                }
                if tab_idx == self.active_tab {
                    if let Some(view) = focus_view {
                        view.update(cx, |v, cx| v.focus(window, cx));
                    }
                    self.sync_window_title(window, cx);
                }
                self.schedule_persist_window_state(window, cx);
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
        let theme = Theme::resolve_surface(
            self.config.settings_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let ui_font = self.ui_font_family.clone();
        let modal = cx.new(|cx| ConnectionManagerModal::new(sidebar, theme, ui_font, window, cx));
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &ConnectionManagerEvent, window, cx| match event {
                ConnectionManagerEvent::Connect(profile) => {
                    let profile = profile.clone();
                    this.overlay = None;
                    this.connect_saved_host(&profile, window, cx);
                }
                ConnectionManagerEvent::SplitRight(profile) => {
                    let config = this.ssh_config_for_host(profile, cx);
                    this.overlay = None;
                    this.split_active_pane_ssh(SplitAxis::Vertical, config, window, cx);
                }
                ConnectionManagerEvent::OpenSftp(profile) => {
                    let config = this.ssh_config_for_host(profile, cx);
                    let label = Some(profile.name.clone());
                    this.open_sftp_for_config(config, label, window, cx);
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

    fn find_settings_tab_index(&self) -> Option<usize> {
        self.tabs.iter().position(Tab::is_settings)
    }

    fn close_settings_tab(
        &mut self,
        revert_preview: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if revert_preview {
            let saved_ui = self.config.ui_theme.clone();
            let saved_scheme = self.config.color_scheme.clone();
            let saved_sftp = self.config.sftp_theme.clone();
            self.apply_theme_preview(&saved_ui, &saved_scheme, saved_sftp.as_deref(), window, cx);
        }
        if let Some(idx) = self.find_settings_tab_index() {
            self.tabs.remove(idx);
            if self.tabs.is_empty() {
                self.add_local_tab(window, cx);
                return;
            }
            if self.active_tab >= self.tabs.len() {
                self.active_tab = self.tabs.len() - 1;
            } else if idx < self.active_tab {
                self.active_tab -= 1;
            }
            self.focus_active_terminal(window, cx);
            self.sync_window_title(window, cx);
            cx.notify();
        }
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings_at(SettingsSection::Appearance, window, cx);
    }

    fn open_settings_at(
        &mut self,
        section: SettingsSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_some() {
            return;
        }
        self.overlay = None;
        if let Some(idx) = self.find_settings_tab_index() {
            if let Some(settings) = self.tabs[idx].settings.as_ref() {
                let state = self.update_state.clone();
                settings.view.update(cx, |modal, cx| {
                    modal.set_section(section, cx);
                    modal.set_update_state(state, cx);
                });
            }
            self.select_tab(idx, window, cx);
            return;
        }
        let config = self.config.clone();
        let schemes = self.schemes.clone();
        let mono_fonts = available_mono_fonts(window);
        let all_fonts = all_installed_fonts(window);
        let sidebar = self.sidebar.clone();
        let ui_font = self.ui_font_family.clone();
        let update_state = self.update_state.clone();

        let modal = cx.new(|cx| {
            SettingsModal::new(
                config,
                schemes,
                mono_fonts,
                all_fonts,
                sidebar,
                ui_font,
                section,
                update_state,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &modal,
            window,
            |this, _, event: &SettingsEvent, window, cx| match event {
                SettingsEvent::PreviewTheme {
                    ui_theme_id,
                    color_scheme_id,
                    sftp_theme_id,
                } => {
                    this.apply_theme_preview(
                        ui_theme_id,
                        color_scheme_id,
                        sftp_theme_id.as_deref(),
                        window,
                        cx,
                    );
                }
                SettingsEvent::Save {
                    config,
                    sync_folder_changed,
                } => {
                    this.config = (**config).clone();
                    bind_keys_with_overrides(cx, &this.config.keybindings);
                    this.apply_config_live(window, cx);
                    let mut needs_vault_unlock = false;
                    if *sync_folder_changed {
                        let cfg = this.config.clone();
                        this.sidebar.update(cx, |sb, cx| {
                            sb.reload_from_config(cfg, cx);
                        });
                        let sb = this.sidebar.read(cx);
                        needs_vault_unlock = !sb.is_unlocked() && sb.vault_exists();
                    } else {
                        let remember = this.config.remember_in_keychain;
                        let require_bio = this.config.require_biometric_unlock;
                        this.sidebar.update(cx, |sb, cx| {
                            sb.sync_config_flags(remember, require_bio, cx);
                        });
                    }
                    this.close_settings_tab(false, window, cx);
                    this.schedule_persist_window_state(window, cx);
                    if needs_vault_unlock {
                        this.open_connection_manager(window, cx);
                    }
                }
                SettingsEvent::VaultDirUpdated(cfg) => {
                    this.config.vault_dir = cfg.vault_dir.clone();
                    this.config.remember_in_keychain = cfg.remember_in_keychain;
                    this.config.require_biometric_unlock = cfg.require_biometric_unlock;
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
                    this.close_settings_tab(true, window, cx);
                    this.show_setup_screen(window, cx);
                }
                SettingsEvent::CheckUpdates(channel) => {
                    this.start_update_check(*channel, false, window, cx);
                }
                SettingsEvent::InstallUpdate(channel) => {
                    this.persist_update_channel(*channel);
                    this.start_update_install(window, cx);
                }
                SettingsEvent::RestoreDeviceSession(device_id) => {
                    this.restore_device_session(*device_id, window, cx);
                }
                SettingsEvent::DeleteDeviceBackup(device_id) => {
                    this.sidebar
                        .update(cx, |sb, cx| sb.delete_device_profile(*device_id, cx));
                }
                SettingsEvent::Close => {
                    this.close_settings_tab(true, window, cx);
                }
            },
        );
        let tab_id = Uuid::new_v4();
        let tab = Tab {
            id: tab_id,
            root: None,
            settings: Some(SettingsTabEntry {
                view: modal,
                _sub: sub,
            }),
            sftp: None,
            active_pane: Uuid::nil(),
            custom_title: None,
            color_tag: None,
            zoomed_pane: None,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            finished_command: None,
            progress: ProgressState::None,
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        cx.notify();
    }

    fn set_update_state(&mut self, state: UpdateState, cx: &mut Context<Self>) {
        self.update_state = state.clone();
        if let Some(idx) = self.find_settings_tab_index()
            && let Some(settings) = self.tabs[idx].settings.as_ref()
        {
            settings
                .view
                .update(cx, |modal, cx| modal.set_update_state(state, cx));
        }
        cx.notify();
    }

    fn start_update_check(
        &mut self,
        channel: UpdateChannel,
        silent_background: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(
            self.update_state,
            UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::ReadyToRestart(_)
        ) {
            return;
        }
        if !silent_background {
            self.set_update_state(UpdateState::Checking, cx);
        }

        let (tx, rx) = async_channel::bounded::<anyhow::Result<Option<crate::updater::ReleaseInfo>>>(1);
        std::thread::Builder::new()
            .name("fjord-update-check".into())
            .spawn(move || {
                if silent_background {
                    std::thread::sleep(Duration::from_secs(3));
                }
                let result = check_for_update(channel);
                let _ = tx.send_blocking(result);
            })
            .ok();

        let weak = cx.entity().downgrade();
        self._update_task = Some(window.spawn(cx, async move |cx| {
            if let Ok(result) = rx.recv().await {
                let _ = cx.update(|_, cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| match result {
                            Ok(Some(release)) => {
                                info!(version = %release.display_version(), "Fjord update available");
                                this.set_update_state(
                                    UpdateState::Available {
                                        release: Box::new(release),
                                        channel,
                                    },
                                    cx,
                                );
                            }
                            Ok(None) => {
                                if !silent_background {
                                    this.set_update_state(
                                        UpdateState::UpToDate {
                                            checked_channel: channel,
                                        },
                                        cx,
                                    );
                                }
                            }
                            Err(err) => {
                                warn!("update check failed: {err:#}");
                                if !silent_background {
                                    this.set_update_state(
                                        UpdateState::Failed(format!("Update check failed: {err}")),
                                        cx,
                                    );
                                }
                            }
                        });
                    }
                });
            }
        }));
    }

    fn persist_update_channel(&mut self, channel: UpdateChannel) {
        let target = channel.as_str();
        if self.config.update_channel != target {
            self.config.update_channel = target.to_string();
            if let Err(err) = self.config.save() {
                warn!("failed to persist update channel `{target}`: {err:#}");
            }
        }
    }

    fn start_update_install(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (release, channel) = match &self.update_state {
            UpdateState::Available { release, channel } => ((**release).clone(), *channel),
            _ => return,
        };
        self.persist_update_channel(channel);
        if !can_self_install_release(&release) {
            open_release_url(&release.html_url, cx);
            return;
        }
        let Some(target) = InstallTarget::detect() else {
            open_release_url(&release.html_url, cx);
            return;
        };

        self.set_update_state(
            UpdateState::Downloading {
                release: Box::new(release.clone()),
                progress: 0.01,
            },
            cx,
        );

        enum Msg {
            Progress(f32),
            Done(anyhow::Result<()>),
        }

        let (tx, rx) = async_channel::bounded::<Msg>(32);
        let rel_for_thread = release.clone();
        let target_for_thread = target.clone();
        if std::thread::Builder::new()
            .name("fjord-update-install".into())
            .spawn(move || {
                let res = download_and_install(&rel_for_thread, &target_for_thread, |p| {
                    let _ = tx.try_send(Msg::Progress(p));
                });
                let _ = tx.send_blocking(Msg::Done(res));
            })
            .is_err()
        {
            self.set_update_state(
                UpdateState::Failed("Failed to start update thread".to_string()),
                cx,
            );
            return;
        }

        let weak = cx.entity().downgrade();
        self._update_task = Some(window.spawn(cx, async move |cx| {
            while let Ok(msg) = rx.recv().await {
                match msg {
                    Msg::Progress(progress) => {
                        let rel = release.clone();
                        let _ = cx.update(|_, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::Downloading {
                                            release: Box::new(rel),
                                            progress,
                                        },
                                        cx,
                                    );
                                });
                            }
                        });
                    }
                    Msg::Done(Ok(())) => {
                        let rel = release.clone();
                        let target_launch = target.clone();
                        let _ = cx.update(|window, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::ReadyToRestart(Box::new(rel)),
                                        cx,
                                    );
                                    mark_app_quitting();
                                    this.persist_closing_window_state(window, cx);
                                    if let Err(err) = target_launch.launch_updated() {
                                        this.set_update_state(
                                            UpdateState::Failed(format!(
                                                "Installed, but restart failed: {err}"
                                            )),
                                            cx,
                                        );
                                    } else {
                                        this.confirmed_close = true;
                                        set_secure_keyboard_entry(false);
                                        cx.quit();
                                    }
                                });
                            }
                        });
                        break;
                    }
                    Msg::Done(Err(err)) => {
                        let _ = cx.update(|_, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.set_update_state(
                                        UpdateState::Failed(format!("Update failed: {err}")),
                                        cx,
                                    );
                                });
                            }
                        });
                        break;
                    }
                }
            }
        }));
    }

    fn on_check_for_updates(
        &mut self,
        _: &CheckForUpdates,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let channel = UpdateChannel::from_name(&self.config.update_channel);
        self.open_settings_at(SettingsSection::Updates, window, cx);
        self.start_update_check(channel, false, window, cx);
    }

    fn open_sftp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() {
            return;
        }
        if let Some(ssh_cfg) = self.active_ssh_config(cx) {
            self.open_sftp_for_config(ssh_cfg, None, window, cx);
        } else {
            // Not on an SSH terminal tab: open Connection Manager so the user can launch
            // a standalone SFTP tab for any saved host.
            self.open_connection_manager(window, cx);
        }
    }

    fn open_sftp_for_config(
        &mut self,
        ssh_cfg: SshConfig,
        display_label: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.overlay = None;
        let target_key = format!("{}@{}:{}", ssh_cfg.username, ssh_cfg.host, ssh_cfg.port);
        if let Some(existing_idx) = self.tabs.iter().position(|t| {
            t.sftp
                .as_ref()
                .is_some_and(|s| s.view.read(cx).ssh_target_key() == target_key)
        }) {
            self.select_tab(existing_idx, window, cx);
            return;
        }

        let theme = Theme::resolve_surface(
            self.config.sftp_theme.as_deref(),
            &self.config.ui_theme,
            &self.config.color_scheme,
            &self.schemes,
        );
        let sftp_prefs = self.config.sftp_view_prefs();
        let ui_font = self.ui_font_family.clone();
        let mono_font = self.mono_font_family.clone();
        let tab_id = Uuid::new_v4();
        let view = cx.new(|cx| {
            SftpBrowserView::new(
                ssh_cfg,
                display_label,
                theme,
                sftp_prefs,
                ui_font,
                mono_font,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &view,
            window,
            move |this, sender, event: &SftpViewEvent, _, cx| match event {
                SftpViewEvent::StateChanged => cx.notify(),
                SftpViewEvent::PrefsChanged(prefs) => {
                    this.config.apply_sftp_view_prefs(prefs);
                    let _ = this.config.save();
                    this.push_vault_settings(cx);
                    for tab in &this.tabs {
                        if let Some(sftp) = &tab.sftp
                            && sftp.view.entity_id() != sender.entity_id()
                        {
                            sftp.view
                                .update(cx, |v, cx| v.set_prefs(prefs.clone(), cx));
                        }
                    }
                    cx.notify();
                }
            },
        );
        let tab = Tab {
            id: tab_id,
            root: None,
            settings: None,
            sftp: Some(SftpTabEntry { view, _sub: sub }),
            active_pane: Uuid::nil(),
            custom_title: None,
            color_tag: None,
            zoomed_pane: None,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            finished_command: None,
            progress: ProgressState::None,
        };
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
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
            PaletteCommand::ReopenClosedTab => self.reopen_closed_tab(window, cx),
            PaletteCommand::NewWindow => {
                window.dispatch_action(Box::new(NewWindow), cx);
            }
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
            PaletteCommand::EqualizeSplits => self.equalize_active_splits(window, cx),
            PaletteCommand::TogglePaneZoom => self.toggle_pane_zoom(window, cx),
            PaletteCommand::ToggleBroadcastInput => self.toggle_broadcast_input(cx),
            PaletteCommand::FocusNextPane => self.cycle_pane(true, window, cx),
            PaletteCommand::FocusPrevPane => self.cycle_pane(false, window, cx),
            PaletteCommand::ClosePane => self.close_active_pane(window, cx),
            PaletteCommand::RenameTab => self.start_rename_active_tab(window, cx),
            PaletteCommand::OpenSettings => self.open_settings(window, cx),
            PaletteCommand::OpenSftp => self.open_sftp(window, cx),
            PaletteCommand::OpenSnippetsAndForwards => self.open_tools(window, cx),
            PaletteCommand::ImportSshConfig => self.import_ssh_config(window, cx),
            PaletteCommand::ToggleSidebar => {
                self.on_toggle_sidebar(&ToggleSidebar, window, cx);
            }
            PaletteCommand::FindInTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| v.open_search(window, cx));
                }
            }
            PaletteCommand::ClearTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
                        v.clear_terminal_and_scrollback(cx);
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::ResetTerminal => {
                if let Some(view) = self.active_pane_view() {
                    view.update(cx, |v, cx| {
                        v.reset_terminal_state(cx);
                        v.focus(window, cx);
                    });
                }
            }
            PaletteCommand::ExportScrollback => self.export_active_scrollback(window, cx),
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
        self.tabs[index].has_bell = false;
        self.tabs[index].has_activity = false;
        self.tabs[index].finished_command = None;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    fn has_active_sessions(&self, cx: &App) -> bool {
        let confirm_always = self.config.confirm_quit_always;
        let mut active = false;
        for tab in &self.tabs {
            tab.for_each_view(&mut |view| {
                let v = view.read(cx);
                if v.is_exited() {
                    return;
                }
                if confirm_always || v.kind() == SessionKind::Ssh || v.is_busy() {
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
            self.persist_closing_window_state(window, cx);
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
                    if quit_app {
                        mark_app_quitting();
                    }
                    this.persist_closing_window_state(window, cx);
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
            mark_app_quitting();
            self.persist_closing_window_state(window, cx);
            self.confirmed_close = true;
            cx.quit();
            return;
        }
        self.prompt_confirm_quit(true, window, cx);
    }

    fn on_close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirmed_close
            || !self.config.confirm_before_quit
            || !self.has_active_sessions(cx)
        {
            self.persist_closing_window_state(window, cx);
            self.confirmed_close = true;
            window.remove_window();
            return;
        }
        self.prompt_confirm_quit(false, window, cx);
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

        if self.tabs[index].is_settings() {
            // Revert any unsaved live theme preview when closing the Settings tab directly.
            let saved_ui = self.config.ui_theme.clone();
            let saved_scheme = self.config.color_scheme.clone();
            let saved_sftp = self.config.sftp_theme.clone();
            self.apply_theme_preview(&saved_ui, &saved_scheme, saved_sftp.as_deref(), window, cx);
        } else if self.tabs.len() > 1
            && let Some(root) = self.tabs[index].root.as_ref()
        {
            let mut leaf_counter = 0usize;
            let mut active_leaf_idx = None;
            let mut zoomed_leaf_idx = None;
            if let Some(saved_root) = capture_pane_node(
                root,
                self.tabs[index].active_pane,
                self.tabs[index].zoomed_pane,
                &mut leaf_counter,
                &mut active_leaf_idx,
                &mut zoomed_leaf_idx,
                cx,
            ) {
                if self.closed_local_tabs.len() >= 16 {
                    self.closed_local_tabs.remove(0);
                }
                self.closed_local_tabs.push(SavedTab {
                    custom_title: self.tabs[index].custom_title.clone(),
                    color_tag: self.tabs[index].color_tag.clone(),
                    active_pane_index: active_leaf_idx.unwrap_or(0),
                    zoomed_pane_index: if saved_root.pane_count() > 1 {
                        zoomed_leaf_idx
                    } else {
                        None
                    },
                    root: saved_root,
                });
            }
        }

        self.tabs.remove(index);

        if self.tabs.is_empty() {
            self.persist_closing_window_state(window, cx);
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
        self.schedule_persist_window_state(window, cx);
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
        if let Some(tab) = self.tabs.get(self.active_tab) {
            if tab.is_settings() {
                window.set_window_title("Settings — Fjord");
            } else if let Some(sftp) = &tab.sftp {
                let host = sftp.view.read(cx).display_host().to_string();
                window.set_window_title(&format!("SFTP · {host} — Fjord"));
            } else if let Some(custom) = &tab.custom_title {
                window.set_window_title(&format!("{custom} — Fjord"));
            } else if let Some(view) = tab.active_view() {
                let title = view.read(cx).default_tab_title();
                window.set_window_title(&format!("{title} — Fjord"));
            } else {
                window.set_window_title("Fjord");
            }
        } else {
            window.set_window_title("Fjord");
        }
    }

    fn ssh_config_for_host(&self, profile: &HostProfile, cx: &App) -> SshConfig {
        let hosts = &self.sidebar.read(cx).snapshot().hosts;
        let mut visited = HashSet::new();
        self.build_ssh_config_for_host(profile, hosts, &mut visited, 0)
    }

    fn build_ssh_config_for_host(
        &self,
        profile: &HostProfile,
        all_hosts: &[HostProfile],
        visited: &mut HashSet<Uuid>,
        depth: usize,
    ) -> SshConfig {
        visited.insert(profile.id);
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
        let jump_host = if depth < 4 {
            profile
                .jump_host_id
                .filter(|jid| !visited.contains(jid))
                .and_then(|jid| all_hosts.iter().find(|h| h.id == jid))
                .map(|jump_profile| {
                    Box::new(self.build_ssh_config_for_host(
                        jump_profile,
                        all_hosts,
                        visited,
                        depth + 1,
                    ))
                })
        } else {
            None
        };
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
            keepalive_interval_secs: self.config.ssh_keepalive_secs,
            forward_agent: profile.forward_agent,
            preferred_key_fingerprint: profile.ssh_key_fingerprint.clone(),
            jump_host,
        }
    }

    fn connect_saved_host(
        &mut self,
        profile: &HostProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let config = self.ssh_config_for_host(profile, cx);
        let color_tag = profile.color.clone();
        self.add_ssh_tab_styled(config, None, color_tag, window, cx);
    }

    fn build_imported_ssh_config(
        &self,
        entry: &ImportedSshHost,
        all_entries: &[ImportedSshHost],
        depth: usize,
    ) -> Result<SshConfig, String> {
        let default_user = self
            .config
            .default_ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let username = entry
            .username
            .clone()
            .or_else(|| default_user.map(ToString::to_string))
            .or_else(|| {
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .ok()
            })
            .unwrap_or_else(|| "root".to_string());

        let jump_host = if depth < 4 {
            entry.proxy_jump.as_deref().and_then(|pj| {
                let first_hop = pj.split(',').next()?.trim();
                if let Some(hop_entry) = all_entries
                    .iter()
                    .find(|e| e.alias.eq_ignore_ascii_case(first_hop))
                {
                    self.build_imported_ssh_config(hop_entry, all_entries, depth + 1)
                        .ok()
                        .map(Box::new)
                } else {
                    let mut parsed = SshConfig::parse_target(first_hop).ok()?;
                    parsed.keepalive_interval_secs = self.config.ssh_keepalive_secs;
                    if self.config.host_key_policy == "strict" {
                        parsed.host_key_policy = HostKeyPolicy::Strict;
                    }
                    Some(Box::new(parsed))
                }
            })
        } else {
            None
        };

        let cfg = SshConfig {
            host: entry.hostname.clone(),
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
            keepalive_interval_secs: self.config.ssh_keepalive_secs,
            forward_agent: entry.forward_agent,
            preferred_key_fingerprint: None,
            jump_host,
        };
        cfg.validate()?;
        Ok(cfg)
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
            return Ok(self.ssh_config_for_host(profile, cx));
        }

        let default_user = self
            .config
            .default_ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // 2. Fall back to `~/.ssh/config` aliases (including `ProxyJump` chains).
        if let Ok(entries) = load_default_ssh_config()
            && let Some(entry) = entries.iter().find(|e| e.alias.eq_ignore_ascii_case(query))
        {
            return self.build_imported_ssh_config(entry, &entries, 0);
        }

        // 3. Direct `user@host[:port]` or hostname target (authenticates via SSH Agent).
        let mut cfg = SshConfig::parse_target(query)?;
        cfg.keepalive_interval_secs = self.config.ssh_keepalive_secs;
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

    fn toggle_pane_zoom(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if tab.pane_count() <= 1 {
            tab.zoomed_pane = None;
            return;
        }
        if tab.zoomed_pane.is_some() {
            tab.zoomed_pane = None;
        } else {
            tab.zoomed_pane = Some(tab.active_pane);
        }
        self.focus_active_terminal(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    fn toggle_broadcast_input(&mut self, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if tab.pane_count() <= 1 && !tab.broadcast_input {
            return;
        }
        let next = !tab.broadcast_input;
        tab.broadcast_input = next;
        tab.for_each_view(&mut |view| {
            view.update(cx, |v, _| v.set_broadcast_enabled(next));
        });
        cx.notify();
    }

    fn forward_broadcast_bytes(
        &self,
        tab_id: Uuid,
        source_pane_id: Uuid,
        bytes: &[u8],
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id && t.broadcast_input && t.zoomed_pane.is_none())
        else {
            return;
        };
        if let Some(root) = &tab.root {
            root.for_each_leaf(&mut |pane_id, entry| {
                if pane_id != source_pane_id {
                    entry.view.read(cx).write_broadcast_bytes(bytes);
                }
            });
        }
    }

    fn forward_broadcast_paste(
        &self,
        tab_id: Uuid,
        source_pane_id: Uuid,
        text: &str,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id && t.broadcast_input && t.zoomed_pane.is_none())
        else {
            return;
        };
        if let Some(root) = &tab.root {
            root.for_each_leaf(&mut |pane_id, entry| {
                if pane_id != source_pane_id {
                    entry.view.read(cx).write_broadcast_paste(text);
                }
            });
        }
    }

    fn equalize_active_splits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let changed = self
            .tabs
            .get_mut(self.active_tab)
            .and_then(|t| t.root.as_mut())
            .is_some_and(PaneNode::equalize_ratios);
        if changed {
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    fn reopen_closed_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_some() || self.overlay.is_some() {
            return;
        }
        let Some(saved_tab) = self.closed_local_tabs.pop() else {
            return;
        };
        let tab_id = Uuid::new_v4();
        let Some(root) = self.restore_pane_node(tab_id, &saved_tab.root, window, cx) else {
            return;
        };
        let leaves = root.leaf_ids();
        let active_pane = leaves
            .get(saved_tab.active_pane_index)
            .copied()
            .unwrap_or_else(|| root.first_leaf_id());
        let zoomed_pane = if leaves.len() > 1 {
            saved_tab
                .zoomed_pane_index
                .and_then(|idx| leaves.get(idx).copied())
        } else {
            None
        };
        self.tabs.push(Tab {
            id: tab_id,
            root: Some(root),
            settings: None,
            sftp: None,
            active_pane,
            custom_title: saved_tab.custom_title,
            color_tag: saved_tab.color_tag,
            zoomed_pane,
            broadcast_input: false,
            has_bell: false,
            has_activity: false,
            finished_command: None,
            progress: ProgressState::None,
        });
        self.active_tab = self.tabs.len() - 1;
        self.focus_active_terminal(window, cx);
        self.sync_window_title(window, cx);
        self.schedule_persist_window_state(window, cx);
        cx.notify();
    }

    fn reconnect_pane_by_id(
        &mut self,
        tab_id: Uuid,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let ssh_config = self.tabs[tab_idx]
            .root
            .as_ref()
            .and_then(|r| r.find(pane_id))
            .and_then(|entry| entry.view.read(cx).ssh_config().cloned());
        let Some(mut ssh_cfg) = ssh_config else {
            return;
        };
        ssh_cfg.keepalive_interval_secs = self.config.ssh_keepalive_secs;
        ssh_cfg.host_key_policy = if self.config.host_key_policy == "strict" {
            HostKeyPolicy::Strict
        } else {
            HostKeyPolicy::TrustOnFirstUse
        };
        let font_config = self.current_font_config();
        let theme = self.theme.clone();
        let cursor_style = self.config.cursor_style.clone();
        let scrollback = self.config.scrollback_lines.clamp(500, 100_000);

        let Ok(created) = TerminalView::spawn_ssh_entity(
            ssh_cfg,
            font_config,
            theme,
            &cursor_style,
            scrollback,
            cx,
        ) else {
            error!("failed to spawn reconnected SSH session");
            return;
        };

        let new_pane_id = created.read(cx).id();
        let broadcast = self.tabs[tab_idx].broadcast_input;
        created.update(cx, |v, _| v.set_broadcast_enabled(broadcast));
        let sub = self.subscribe_pane(tab_id, new_pane_id, &created, window, cx);

        if let Some(root) = self.tabs[tab_idx].root.as_mut()
            && root.replace_leaf(
                pane_id,
                new_pane_id,
                PaneEntry {
                    view: created.clone(),
                    _subscription: sub,
                },
            )
        {
            if self.tabs[tab_idx].active_pane == pane_id {
                self.tabs[tab_idx].active_pane = new_pane_id;
            }
            if self.tabs[tab_idx].zoomed_pane == Some(pane_id) {
                self.tabs[tab_idx].zoomed_pane = Some(new_pane_id);
            }
            if tab_idx == self.active_tab {
                created.update(cx, |v, cx| v.focus(window, cx));
            }
            self.sync_window_title(window, cx);
            cx.notify();
        }
    }

    fn export_active_scrollback(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(view) = self.active_pane_view() else {
            return;
        };
        let transcript = view.read(cx).export_scrollback_text();
        let default_dir = dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let default_name = format!("fjord-session-{unix_secs}.log");
        let receiver = cx.prompt_for_new_path(&default_dir, Some(&default_name));
        let task = window.spawn(cx, async move |_cx| {
            let Ok(Ok(Some(dest_path))) = receiver.await else {
                return;
            };
            if let Ok(meta) = std::fs::symlink_metadata(&dest_path)
                && meta.file_type().is_symlink()
            {
                warn!("Refusing to export scrollback over a symlink");
                return;
            }
            let write_res: std::io::Result<()> = (|| {
                use std::io::Write as _;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let mut file = opts.open(&dest_path)?;
                if !file.metadata()?.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing non-regular export target",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
                file.write_all(transcript.as_bytes())?;
                file.sync_all()?;
                Ok(())
            })();
            if let Err(err) = write_res {
                warn!(path = %dest_path.display(), "Failed to write exported scrollback: {err}");
            } else {
                info!(path = %dest_path.display(), "Exported terminal scrollback log");
            }
        });
        self._export_task = Some(task);
    }

    fn handle_terminal_notification(&mut self, note: &TerminalNotification, window: &Window) {
        if window.is_window_active() {
            return;
        }
        let now = Instant::now();
        if let Some(prev) = self.last_notification_at
            && now.saturating_duration_since(prev) < Duration::from_secs(2)
        {
            return;
        }
        self.last_notification_at = Some(now);

        let title = note
            .title
            .clone()
            .unwrap_or_else(|| "Fjord".to_string());
        let body = note.body.clone();

        std::thread::spawn(move || {
            #[cfg(target_os = "macos")]
            {
                let _ = std::process::Command::new("/usr/bin/osascript")
                    .args([
                        "-e",
                        "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv)\nend run",
                        "--",
                        &body,
                        &title,
                    ])
                    .output();
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (title, body);
            }
        });
    }

    fn start_rename_active_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let tab_id = tab.id;
            self.start_rename_tab(tab_id, window, cx);
        }
    }

    fn start_rename_tab(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        if tab.is_settings() {
            return;
        }
        let initial = tab
            .custom_title
            .clone()
            .or_else(|| tab.active_view().map(|v| v.read(cx).default_tab_title().to_string()))
            .unwrap_or_default();
        self.tab_context_menu = None;
        let field = TextFieldState::with_text(initial);
        field.select_all();
        self.renaming_tab = Some((tab_id, field));
        self.rename_focus_handle.focus(window, cx);
        cx.notify();
    }

    fn cancel_rename_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.renaming_tab.take().is_some() {
            self.focus_active_terminal(window, cx);
            cx.notify();
        }
    }

    fn duplicate_tab_by_id(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        if tab.is_special() {
            return;
        }
        let ssh_cfg = tab
            .active_view()
            .and_then(|v| v.read(cx).ssh_config().cloned());
        let local_cwd = tab
            .active_view()
            .and_then(|v| v.read(cx).current_working_dir());
        let custom_title = tab.custom_title.clone();
        let color_tag = tab.color_tag.clone();

        if let Some(cfg) = ssh_cfg {
            self.add_ssh_tab_styled(cfg, custom_title, color_tag, window, cx);
        } else {
            self.add_local_tab_in(local_cwd, window, cx);
        }
    }

    fn close_other_tabs(&mut self, keep_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let ids_to_close: Vec<Uuid> = self
            .tabs
            .iter()
            .filter(|t| t.id != keep_id)
            .map(|t| t.id)
            .collect();
        for id in ids_to_close {
            self.close_tab_by_id(id, window, cx);
        }
    }

    fn close_tabs_to_right(&mut self, tab_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let ids_to_close: Vec<Uuid> = self
            .tabs
            .iter()
            .skip(idx + 1)
            .map(|t| t.id)
            .collect();
        for id in ids_to_close {
            self.close_tab_by_id(id, window, cx);
        }
    }

    fn commit_rename_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((tab_id, field)) = self.renaming_tab.take() {
            let raw = field.text();
            let trimmed = raw.trim().to_string();
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.custom_title = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.chars().take(64).collect())
                };
            }
            self.sync_window_title(window, cx);
            self.focus_active_terminal(window, cx);
            self.schedule_persist_window_state(window, cx);
            cx.notify();
        }
    }

    fn on_rename_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        match key {
            "enter" => {
                self.commit_rename_tab(window, cx);
                cx.stop_propagation();
                return;
            }
            "escape" => {
                self.cancel_rename_tab(window, cx);
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if let Some((_, field)) = &self.renaming_tab {
            let field = field.clone();
            let outcome = field.handle_key_down(event, false, cx);
            if outcome.handled {
                if outcome.text_changed && field.text().chars().count() > 64 {
                    let truncated: String = field.text().chars().take(64).collect();
                    field.set_text(truncated);
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }

    fn move_tab_by(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.tabs.len() <= 1 {
            return;
        }
        let target = (self.active_tab as isize + delta).clamp(0, self.tabs.len() as isize - 1) as usize;
        if target != self.active_tab {
            self.tabs.swap(self.active_tab, target);
            self.active_tab = target;
            cx.notify();
        }
    }

    fn reorder_tab_to(&mut self, dragged_id: Uuid, target_idx: usize, cx: &mut Context<Self>) {
        let Some(from_idx) = self.tabs.iter().position(|t| t.id == dragged_id) else {
            return;
        };
        if from_idx == target_idx || target_idx >= self.tabs.len() {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let tab = self.tabs.remove(from_idx);
        self.tabs.insert(target_idx, tab);
        if let Some(aid) = active_id
            && let Some(new_active) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = new_active;
        }
        cx.notify();
    }

    fn handle_ipc_command(
        &mut self,
        dispatched: DispatchedCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.activate(true);
        window.activate_window();

        if self.setup_screen.is_some() {
            warn!("Ignoring IPC command while first-run setup screen is active");
            return;
        }

        // Untrusted external `fjord://` URLs must be explicitly confirmed before initiating SSH/SFTP
        // connections or opening shells in arbitrary directories.
        if dispatched.origin == CommandOrigin::ExternalUrl {
            let confirmation_detail = match &dispatched.command {
                IpcCommand::Ssh { target, .. } => {
                    let safe = fjord_ssh::sanitize_terminal_text(target);
                    let agent_note = self
                        .resolve_ipc_ssh_config(target, cx)
                        .ok()
                        .filter(|cfg| cfg.forward_agent)
                        .map(|_| "\n\nWarning: SSH Agent Forwarding (ForwardAgent) is enabled for this host.")
                        .unwrap_or("");
                    Some(format!(
                        "An external link requested an SSH connection to:\n\n{safe}{agent_note}"
                    ))
                }
                IpcCommand::Sftp { target } => {
                    let safe = fjord_ssh::sanitize_terminal_text(target);
                    Some(format!(
                        "An external link requested an SFTP connection to:\n\n{safe}"
                    ))
                }
                IpcCommand::NewTab { cwd: Some(dir) } | IpcCommand::Split { cwd: Some(dir), .. } => {
                    let safe = fjord_ssh::sanitize_terminal_text(dir);
                    Some(format!(
                        "An external link requested opening a local shell in:\n\n{safe}"
                    ))
                }
                IpcCommand::Focus | IpcCommand::NewTab { cwd: None } | IpcCommand::Split { cwd: None, .. } => {
                    None
                }
            };

            if let Some(detail) = confirmation_detail {
                let cmd = dispatched.command;
                let prompt = window.prompt(
                    PromptLevel::Warning,
                    "Allow external fjord:// request?",
                    Some(&detail),
                    &[PromptButton::ok("Allow"), PromptButton::cancel("Cancel")],
                    cx,
                );
                cx.spawn_in(window, async move |weak, cx| {
                    if matches!(prompt.await, Ok(0)) {
                        let _ = weak.update_in(cx, |this, window, cx| {
                            this.execute_ipc_command(cmd, window, cx);
                        });
                    }
                })
                .detach();
                return;
            }
        }

        self.execute_ipc_command(dispatched.command, window, cx);
    }

    fn execute_ipc_command(
        &mut self,
        cmd: IpcCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
                Ok(ssh_cfg) => self.open_sftp_for_config(ssh_cfg, None, window, cx),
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
            self.sidebar.update(cx, |sb, _| sb.clear_sensitive_inputs());
            self.focus_active_terminal(window, cx);
        }
        self.sync_secure_keyboard_entry(window, cx);
        self.schedule_persist_window_state(window, cx);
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

    fn on_toggle_pane_zoom(
        &mut self,
        _: &TogglePaneZoom,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_pane_zoom(window, cx);
    }

    fn on_equalize_splits(
        &mut self,
        _: &EqualizeSplits,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.equalize_active_splits(window, cx);
    }

    fn on_reopen_closed_tab(
        &mut self,
        _: &ReopenClosedTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.reopen_closed_tab(window, cx);
    }

    fn on_toggle_broadcast_input(
        &mut self,
        _: &ToggleBroadcastInput,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_broadcast_input(cx);
    }

    fn on_rename_tab(&mut self, _: &RenameTab, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.start_rename_active_tab(window, cx);
        }
    }

    fn on_move_tab_left(&mut self, _: &MoveTabLeft, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.move_tab_by(-1, cx);
            self.schedule_persist_window_state(window, cx);
        }
    }

    fn on_move_tab_right(&mut self, _: &MoveTabRight, window: &mut Window, cx: &mut Context<Self>) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.move_tab_by(1, cx);
            self.schedule_persist_window_state(window, cx);
        }
    }

    fn on_export_scrollback(
        &mut self,
        _: &ExportScrollback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.setup_screen.is_none() && self.overlay.is_none() {
            self.export_active_scrollback(window, cx);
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
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(Tab::is_settings)
        {
            self.close_settings_tab(true, window, cx);
        } else {
            self.open_settings(window, cx);
        }
    }

    fn on_open_sftp(&mut self, _: &OpenSftp, window: &mut Window, cx: &mut Context<Self>) {
        self.open_sftp(window, cx);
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
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        if self.split_drag.take().is_some() {
            changed = true;
        }
        if self.dragging_tab.take().is_some() {
            changed = true;
        }
        if changed {
            self.schedule_persist_window_state(window, cx);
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

    fn render_setup_titlebar(&self, window: &Window) -> impl IntoElement {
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
    fn render_windows_controls(&self, window: &Window) -> impl IntoElement {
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
    fn render_app_menu_dropdown(&self, cx: &mut Context<Self>) -> AnyElement {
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

    fn render_tab_bar(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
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
                let is_special = tab.is_special();
                let (auto_title, is_exited, kind, any_busy) = if is_settings {
                    ("Settings".into(), false, SessionKind::Local, false)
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
                let dot_color = if is_settings {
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
                } else if is_cmd_ok {
                    rgb(0x4ade80).into()
                } else if is_activity {
                    rgb(0x38bdf8).into()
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
                    .when(is_active, |s| {
                        s.bg(active_bg)
                            .border_color(active_border)
                            .text_color(tab_theme.text_primary)
                    })
                    .when(!is_active, |s| {
                        s.border_color(rgba(0x00000000))
                            .text_color(if has_attention {
                                tab_theme.text_primary
                            } else {
                                tab_theme.text_secondary
                            })
                            .hover(|h| {
                                h.bg(tab_theme.tab_hover_bg)
                                    .text_color(tab_theme.text_primary)
                            })
                    })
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
                        cx.listener(move |this, _, window, cx| {
                            this.tab_context_menu = None;
                            this.dragging_tab = Some(tab_id);
                            this.select_tab(idx, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                            this.app_menu_open = false;
                            this.app_menu_submenu = None;
                            this.dragging_tab = None;
                            this.open_tab_context_menu(tab_id, event.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                        if event.pressed_button == Some(MouseButton::Left)
                            && let Some(dragged_id) = this.dragging_tab
                            && dragged_id != tab_id
                        {
                            this.reorder_tab_to(dragged_id, idx, cx);
                        }
                    }))
                    .when(!is_active && has_attention && progress_bar.is_none(), |s| {
                        let bar_color = if is_bell {
                            rgb(0xf0a040)
                        } else if is_cmd_failed {
                            rgb(0xe06c75)
                        } else if is_cmd_ok {
                            rgb(0x4ade80)
                        } else {
                            rgb(0x38bdf8)
                        };
                        s.child(
                            div()
                                .absolute()
                                .bottom(px(0.0))
                                .left(px(10.0))
                                .right(px(10.0))
                                .h(px(2.0))
                                .rounded_t(px(1.5))
                                .bg(bar_color),
                        )
                    })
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
                            } else if any_busy && !has_attention && !is_exited && !is_settings {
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
                                    .when(!is_active && !has_attention, |d| d.opacity(0.75))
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
                            .when(is_active, |d| d.font_weight(FontWeight::MEDIUM))
                            .child(title),
                    )
                    .when(is_bell || is_cmd_failed || is_cmd_ok, |el| {
                        let (badge_text, badge_color) = if is_bell {
                            ("!", rgb(0xf0a040))
                        } else if is_cmd_failed {
                            ("!", rgb(0xe06c75))
                        } else {
                            ("✓", rgb(0x4ade80))
                        };
                        el.child(
                            div()
                                .flex_none()
                                .px(px(4.0))
                                .py(px(0.5))
                                .rounded(px(3.5))
                                .bg(tab_theme.chrome_bg)
                                .border_1()
                                .border_color(badge_color)
                                .text_size(px(9.5))
                                .text_color(badge_color)
                                .child(badge_text),
                        )
                    })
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
                                        this.dragging_tab = None;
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
                s.child(div().flex_none().w(px(78.0)).h_full())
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
            .child(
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
                    .text_size(px(15.0))
                    .text_color(theme.text_secondary)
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
                    .child("+"),
            )
            .child(
                div()
                    .id("titlebar-drag-spacer")
                    .window_control_area(WindowControlArea::Drag)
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
            .child(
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
            );

        #[cfg(target_os = "windows")]
        let titlebar = titlebar.child(self.render_windows_controls(window));
        #[cfg(not(target_os = "windows"))]
        let _ = window;

        titlebar
    }

    #[allow(clippy::too_many_arguments)]
    fn render_pane_card(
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
        let header_info = entry.view.read(cx).pane_header_info();

        let border_color = if broadcast_active {
            rgb(0xf0a040).into()
        } else {
            theme.pane_border(multi_pane, is_active)
        };
        let header_bg = theme.pane_header_bg(active_chrome);
        let header_border = theme.pane_header_border(active_chrome);
        let title_color = if active_chrome {
            theme.text_primary
        } else {
            theme.text_secondary
        };
        let subtitle_color = theme.text_muted;
        let show_pane_tools = is_active;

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
    fn render_pane_node(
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

    fn open_tab_context_menu(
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

    fn render_tab_context_menu(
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

    fn render_rename_tab_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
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

    fn render_overlay(&self) -> Option<AnyElement> {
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

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_fullscreen = window.is_fullscreen();
        // On macOS, WindowServer draws the native 1px continuous-corner window rim automatically
        // via `sync_native_window_appearance`; draw a clean 1px fallback border on other OSes.
        let draw_manual_border = !cfg!(target_os = "macos") && !is_fullscreen;
        let window_border = self.theme.window_border();

        self.sync_secure_keyboard_entry(window, cx);

        if let Some(setup) = &self.setup_screen {
            return div()
                .flex()
                .flex_col()
                .size_full()
                .bg(self.theme.chrome_bg)
                .when(draw_manual_border, |el| {
                    el.border_1().border_color(window_border).overflow_hidden()
                })
                .on_action(cx.listener(Self::on_close_window))
                .on_action(cx.listener(Self::on_quit))
                .child(self.render_setup_titlebar(window))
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
        let is_settings_active = self
            .tabs
            .get(self.active_tab)
            .is_some_and(Tab::is_special);
        let canvas_inset = if is_settings_active {
            0.0
        } else {
            PANE_CANVAS_PAD_PX * 2.0
        };
        let pane_avail_w =
            (f32::from(viewport.width) - sidebar_w - border_inset - canvas_inset).max(200.0);
        let pane_avail_h = (f32::from(viewport.height)
            - self.theme.titlebar_height
            - border_inset
            - canvas_inset)
            .max(120.0);

        self.sync_secure_keyboard_entry(window, cx);
        let active_pane_tree = self.tabs.get(self.active_tab).and_then(|tab| {
            if let Some(settings) = &tab.settings {
                return Some(settings.view.clone().into_any_element());
            }
            if let Some(sftp) = &tab.sftp {
                return Some(sftp.view.clone().into_any_element());
            }
            tab.root.as_ref().map(|root| {
                if let Some(zoomed_id) = tab.zoomed_pane
                    && let Some(entry) = root.find(zoomed_id)
                {
                    return self.render_pane_card(
                        tab.id,
                        zoomed_id,
                        entry,
                        true,
                        false,
                        tab.broadcast_input,
                        cx,
                    );
                }
                self.render_pane_node(
                    tab.id,
                    root,
                    tab.active_pane,
                    tab.pane_count() > 1,
                    tab.broadcast_input,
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
            .bg(self.theme.pane_canvas_bg())
            .when(draw_manual_border, |el| {
                el.border_1().border_color(window_border).overflow_hidden()
            })
            .on_mouse_move(cx.listener(|this, event, window, cx| {
                this.last_activity = Instant::now();
                this.on_split_mouse_move(event, window, cx);
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.last_activity = Instant::now();
                    if this.tab_context_menu.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_modifiers_changed(cx.listener(|this, event: &ModifiersChangedEvent, window, cx| {
                let m = &event.modifiers;
                let should_show = if !window.is_window_active() {
                    false
                } else if cfg!(target_os = "macos") {
                    m.platform && !m.control && !m.alt && !m.shift
                } else {
                    m.alt && !m.control && !m.platform && !m.shift
                };
                if this.show_tab_numbers != should_show {
                    this.show_tab_numbers = should_show;
                    cx.notify();
                }
            }))
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                this.last_activity = Instant::now();
                if event.keystroke.key == "escape" {
                    if this.tab_context_menu.take().is_some() {
                        cx.notify();
                        cx.stop_propagation();
                    } else if this.app_menu_open {
                        this.app_menu_open = false;
                        this.app_menu_submenu = None;
                        cx.notify();
                        cx.stop_propagation();
                    }
                }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_split_mouse_up))
            .on_action(cx.listener(Self::on_new_tab))
            .on_action(cx.listener(Self::on_open_connection_manager))
            .on_action(cx.listener(Self::on_quick_connect))
            .on_action(cx.listener(Self::on_split_right))
            .on_action(cx.listener(Self::on_split_down))
            .on_action(cx.listener(Self::on_split_right_ssh))
            .on_action(cx.listener(Self::on_equalize_splits))
            .on_action(cx.listener(Self::on_reopen_closed_tab))
            .on_action(cx.listener(Self::on_toggle_pane_zoom))
            .on_action(cx.listener(Self::on_toggle_broadcast_input))
            .on_action(cx.listener(Self::on_focus_next_pane))
            .on_action(cx.listener(Self::on_focus_prev_pane))
            .on_action(cx.listener(Self::on_close_pane))
            .on_action(cx.listener(Self::on_rename_tab))
            .on_action(cx.listener(Self::on_move_tab_left))
            .on_action(cx.listener(Self::on_move_tab_right))
            .on_action(cx.listener(Self::on_export_scrollback))
            .on_action(cx.listener(Self::on_find))
            .on_action(cx.listener(Self::on_open_palette))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(Self::on_check_for_updates))
            .on_action(cx.listener(Self::on_open_sftp))
            .on_action(cx.listener(Self::on_open_tools))
            .on_action(cx.listener(Self::on_import_ssh_config))
            .on_action(cx.listener(Self::on_toggle_sidebar))
            .on_action(cx.listener(Self::on_close_tab))
            .on_action(cx.listener(Self::on_close_window))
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
            .child(self.render_tab_bar(window, cx))
            .when_some(self.config_notice.clone(), |root, notice| {
                let msg = match notice {
                    ConfigLoadNotice::NewerVersion {
                        file_version,
                        backup_path,
                        ..
                    } => {
                        let bak = backup_path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .map(|n| n.to_string_lossy().into_owned());
                        match bak {
                            Some(name) => format!(
                                "config.json was saved by a newer Fjord schema (v{file_version}). A backup was saved to {name}."
                            ),
                            None => format!(
                                "config.json was saved by a newer Fjord schema (v{file_version}). Loaded compatible settings."
                            ),
                        }
                    }
                    ConfigLoadNotice::RecoveredCorrupt { backup_path, .. } => {
                        let bak = backup_path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .map(|n| n.to_string_lossy().into_owned());
                        match bak {
                            Some(name) => format!(
                                "Could not parse config.json — loaded default settings and saved a backup to {name}."
                            ),
                            None => {
                                "Could not parse config.json — loaded default settings.".to_string()
                            }
                        }
                    }
                    ConfigLoadNotice::Migrated { .. } => String::new(),
                };
                if msg.is_empty() {
                    return root;
                }
                let theme = self.theme.clone();
                root.child(
                    div()
                        .id("config-notice-banner")
                        .flex_none()
                        .w_full()
                        .px(px(14.0))
                        .py(px(6.0))
                        .bg(theme.badge_bg)
                        .border_b_1()
                        .border_color(theme.chrome_border)
                        .font_family(self.ui_font_family.clone())
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(10.0))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(theme.text_primary)
                                .child(msg),
                        )
                        .child(
                            div()
                                .id("config-notice-dismiss")
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(move |h| {
                                    h.bg(theme.button_hover_bg)
                                        .text_color(theme.text_primary)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.config_notice = None;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Dismiss"),
                        ),
                )
            })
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
                            .when(!is_settings_active, |el| {
                                el.bg(self.theme.pane_canvas_bg()).p(px(PANE_CANVAS_PAD_PX))
                            })
                            .when_some(active_pane_tree, |container, tree| container.child(tree)),
                    ),
            )
            .when_some(overlay, |root, ov| root.child(ov))
            .when_some(
                self.mfa_modal.as_ref().map(|m| m.view.clone()),
                |root, modal| root.child(modal),
            )
            .when(self.app_menu_open, |root| {
                #[cfg(not(target_os = "macos"))]
                {
                    root.child(self.render_app_menu_dropdown(cx))
                }
                #[cfg(target_os = "macos")]
                {
                    root
                }
            })
            .when_some(
                self.tab_context_menu
                    .and_then(|(id, pos)| self.render_tab_context_menu(id, pos, window, cx)),
                |root, menu| root.child(menu),
            )
            .when_some(self.render_rename_tab_modal(cx), |root, modal| {
                root.child(modal)
            })
            .into_any_element()
    }
}

/// Guard against degenerate bounds reported when a window is minimized (e.g. Windows `-32000`).
fn window_bounds_are_sane(wb: WindowBounds) -> bool {
    let b = match wb {
        WindowBounds::Windowed(b) | WindowBounds::Maximized(b) | WindowBounds::Fullscreen(b) => b,
    };
    let x = f32::from(b.origin.x);
    let y = f32::from(b.origin.y);
    let w = f32::from(b.size.width);
    let h = f32::from(b.size.height);
    x.is_finite()
        && y.is_finite()
        && w.is_finite()
        && h.is_finite()
        && x > -16_000.0
        && y > -16_000.0
        && w >= 300.0
        && h >= 200.0
}

/// Serialize a live split-pane tree into a `SavedPaneNode`, retaining only local terminal panes
/// (never writing SSH hosts, usernames, or credentials into plaintext window state).
fn capture_pane_node(
    node: &PaneNode<PaneEntry>,
    active_pane: Uuid,
    zoomed_pane: Option<Uuid>,
    leaf_counter: &mut usize,
    active_leaf_idx: &mut Option<usize>,
    zoomed_leaf_idx: &mut Option<usize>,
    cx: &App,
) -> Option<SavedPaneNode> {
    match node {
        PaneNode::Leaf { id, value } => {
            let view = value.view.read(cx);
            if view.kind() != SessionKind::Local {
                return None;
            }
            let idx = *leaf_counter;
            *leaf_counter += 1;
            if *id == active_pane {
                *active_leaf_idx = Some(idx);
            }
            if zoomed_pane == Some(*id) {
                *zoomed_leaf_idx = Some(idx);
            }
            let cwd = view
                .current_working_dir()
                .map(|p| p.to_string_lossy().into_owned());
            Some(SavedPaneNode::Leaf { cwd })
        }
        PaneNode::Split {
            axis,
            ratio,
            first,
            second,
            ..
        } => {
            let f = capture_pane_node(
                first,
                active_pane,
                zoomed_pane,
                leaf_counter,
                active_leaf_idx,
                zoomed_leaf_idx,
                cx,
            );
            let s = capture_pane_node(
                second,
                active_pane,
                zoomed_pane,
                leaf_counter,
                active_leaf_idx,
                zoomed_leaf_idx,
                cx,
            );
            match (f, s) {
                (Some(first_node), Some(second_node)) => Some(SavedPaneNode::Split {
                    axis: (*axis).into(),
                    ratio: *ratio,
                    first: Box::new(first_node),
                    second: Box::new(second_node),
                }),
                (Some(only), None) | (None, Some(only)) => Some(only),
                (None, None) => None,
            }
        }
    }
}
