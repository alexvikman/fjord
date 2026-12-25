//! Top-level Fjord window workspace: first-run setup screen, integrated titlebar, tab strip,
//! vault sidebar, active terminal, Settings view, and overlays.

mod actions_ipc;
mod chrome;
mod mods_ui;
mod overlays;
mod panes_ui;
mod session;
mod tabs;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use fjord_ssh::forward::PortForwardManager;
use fjord_ssh::ssh::{HostKeyPolicy, KeyboardInteractivePrompt, SshAuth, SshConfig};
use fjord_ssh::ssh_config::{ImportedSshHost, load_default_ssh_config};
use fjord_term::input::OptionAsAlt;
use fjord_term::{ProgressState, RgbColor, TerminalNotification, TriggerActionKind, TriggerRuleSpec};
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
    SplitRightSsh, ToggleBroadcastInput, TogglePaneZoom, ToggleSessionLogging, ToggleSidebar,
    ZoomIn, ZoomOut, ZoomReset, bind_keys_with_overrides,
};
use crate::command_palette::{CommandPalette, PaletteCommand, PaletteEvent};
use crate::connection_manager::{
    ConnectionManagerEvent, ConnectionManagerModal, ConnectionManagerTarget,
};
use crate::ipc::{
    CommandOrigin, DispatchedCommand, IpcCommand, SplitDirection, resolve_existing_cwd,
};
use crate::mfa_modal::{MfaModal, MfaModalEvent};
use crate::native_menu::{self, NativeMenuItem};
use crate::pane_tree::{MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneDropZone, PaneNode, SplitAxis};
use crate::quick_connect::{QuickConnectEvent, QuickConnectModal};
use crate::security::{
    send_desktop_notification, set_secure_keyboard_entry, set_window_secure_keyboard_entry,
};
use crate::session_state::{
    SavedPaneNode, SavedTab, SavedWindowState, mark_app_quitting, parse_saved_app_state_json,
    record_live_window, record_window_closing, resolve_saved_cwd, serialize_live_app_state_json,
    unregister_dropped_window, write_app_state_snapshot,
};
use crate::settings::{SettingsEvent, SettingsModal, SettingsSection};
use crate::setup_screen::{SetupEvent, SetupScreen};
use crate::sftp::{SftpBrowserView, SftpViewEvent};
use crate::sidebar::{SidebarEvent, VaultSidebar};
use crate::ssh_event_log_modal::{SshEventLogEvent, SshEventLogModal};
use crate::terminal_view::{SessionKind, TerminalFontConfig, TerminalView, TerminalViewEvent};
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{
    ColorScheme, Theme, all_installed_fonts, available_mono_fonts, host_color_hex,
    load_all_color_schemes_for, resolve_mono_font_family, resolve_startup_mono_font_family,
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

struct PaneEntry {
    view: Entity<TerminalView>,
    _subscription: Subscription,
}

struct SettingsTabEntry {
    view: Entity<SettingsModal>,
    _sub: Subscription,
    _obs: Subscription,
}

struct SftpTabEntry {
    view: Entity<SftpBrowserView>,
    _sub: Subscription,
}

struct ConnectionsTabEntry {
    view: Entity<ConnectionManagerModal>,
    _sub: Subscription,
    _obs: Subscription,
    return_to_tab: Option<Uuid>,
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
    connections: Option<ConnectionsTabEntry>,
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

    fn is_connections(&self) -> bool {
        self.connections.is_some()
    }

    fn is_special(&self) -> bool {
        self.is_settings() || self.is_sftp() || self.is_connections()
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

#[derive(Debug, Clone)]
pub(super) enum DockDragSource {
    /// Dragging a terminal pane by its rounded card header.
    Pane {
        tab_id: Uuid,
        pane_id: Uuid,
        label: SharedString,
    },
    /// Dragging a tab pill from the titlebar (reorders horizontally or docks down into active tab).
    Tab {
        tab_id: Uuid,
        is_terminal: bool,
        label: SharedString,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DockDropTarget {
    /// Dock or swap onto a pane inside the active tab.
    Pane {
        tab_id: Uuid,
        pane_id: Uuid,
        zone: PaneDropZone,
    },
    /// Move a dragged pane into another terminal tab pill in the tab bar.
    TabPill {
        tab_id: Uuid,
    },
    /// Detach a dragged pane from a multi-pane tab into its own new tab.
    NewTab,
}

#[derive(Debug, Clone)]
pub(super) struct DockDragState {
    pub(super) source: DockDragSource,
    pub(super) start_pos: gpui::Point<Pixels>,
    pub(super) current_pos: gpui::Point<Pixels>,
    pub(super) active: bool,
    pub(super) target: Option<DockDropTarget>,
}

struct ActiveSetup {
    view: Entity<SetupScreen>,
    _sub: Subscription,
}

struct ActiveMfa {
    view: Entity<MfaModal>,
    _sub: Subscription,
    _done_tx: async_channel::Sender<()>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum SshLaunchTarget {
    NewTab,
    Split(SplitAxis),
    ReplacePane { tab_id: Uuid, pane_id: Uuid },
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
    Tools {
        view: Entity<ToolsModal>,
        _sub: Subscription,
    },
    SshEventLog {
        view: Entity<SshEventLogModal>,
        _sub: Subscription,
    },
}

enum ClosedItem {
    LocalTab(SavedTab),
    SshTab {
        config: SshConfig,
        custom_title: Option<String>,
        color_tag: Option<String>,
        env_badge: Option<String>,
    },
    SplitPane {
        tab_id: Uuid,
        local_cwd: Option<PathBuf>,
        ssh: Option<(SshConfig, Option<String>, Option<String>)>,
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
    closed_items: Vec<ClosedItem>,
    active_tab: usize,
    show_tab_numbers: bool,
    sidebar: Entity<VaultSidebar>,
    _sidebar_subscription: Subscription,
    sidebar_open: bool,
    forwards: Arc<PortForwardManager>,
    pane_forwards: HashMap<Uuid, Vec<String>>,
    setup_screen: Option<ActiveSetup>,
    overlay: Option<ActiveOverlay>,
    mfa_modal: Option<ActiveMfa>,
    app_menu_open: bool,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    app_menu_submenu: Option<AppMenuSubmenu>,
    tab_context_menu: Option<(Uuid, gpui::Point<Pixels>)>,
    _tab_menu_task: Option<Task<()>>,
    split_drag: Option<SplitDrag>,
    ssh_launch_target: SshLaunchTarget,
    quit_prompt_open: bool,
    confirmed_close: bool,
    renaming_tab: Option<(Uuid, TextFieldState)>,
    rename_focus_handle: FocusHandle,
    dock_drag: Option<DockDragState>,
    pane_bounds: Rc<RefCell<HashMap<Uuid, Bounds<Pixels>>>>,
    tab_bounds: Rc<RefCell<HashMap<Uuid, Bounds<Pixels>>>>,
    last_notification_at: Option<Instant>,
    last_activity: Instant,
    last_activity_wall: SystemTime,
    update_state: UpdateState,
    _update_task: Option<Task<()>>,
    _export_task: Option<Task<()>>,
    _auto_lock_task: Task<()>,
    window_id: Uuid,
    window_secure_id: u64,
    _activation_subscription: Subscription,
    _bounds_subscription: Subscription,
    last_valid_window_bounds: Option<WindowBounds>,
    last_display_uuid: Option<String>,
    last_window_title: Option<String>,
    _save_state_task: Option<Task<()>>,
    last_device_backup_at: Option<Instant>,
    mod_registry: crate::ui_mods::ModRegistry,
    mods_safe_mode: bool,
    mcp_approved_panes: std::collections::HashSet<Uuid>,
    pending_mcp_approval: Option<PendingMcpApproval>,
    started_at: Instant,
    _mod_anim_task: Option<Task<()>>,
    _customization_watcher: Option<fjord_vault::VaultWatcher>,
    _customization_watch_task: Option<Task<()>>,
}

#[derive(Debug, Clone)]
pub(super) struct PendingMcpApproval {
    pub pane_id: Uuid,
    pub pane_title: String,
    pub pane_kind: String,
    pub requested_action: String,
}

impl Drop for Workspace {
    fn drop(&mut self) {
        set_window_secure_keyboard_entry(self.window_secure_id, false);
        unregister_dropped_window(self.window_id);
    }
}

impl Workspace {
    pub(crate) fn is_vault_unlocked(&self, cx: &App) -> bool {
        self.sidebar.read(cx).is_unlocked()
    }

    pub fn new(
        window: &mut Window,
        initial_command: Option<DispatchedCommand>,
        saved_session: Option<SavedWindowState>,
        cx: &mut Context<Self>,
    ) -> Self {
        let load_res = LocalAppConfig::load_with_report();
        let config = load_res.config;
        let config_notice = match load_res.notice {
            Some(ConfigLoadNotice::Migrated { .. }) => None,
            other => other,
        };
        let schemes = load_all_color_schemes_for(&config.vault_dir);
        let mod_registry = crate::ui_mods::ModRegistry::load_for_vault(&config.vault_dir);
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
                    let unlocked = this.sidebar.read(cx).is_unlocked();
                    if !unlocked {
                        this.cleanup_unlocked_ui_state(cx);
                    } else if let Some(ActiveOverlay::Tools { view, .. }) = &this.overlay {
                        let snap = this.sidebar.read(cx).snapshot().without_hosts();
                        view.update(cx, |tools, cx| tools.update_snapshot(snap, cx));
                    }
                    cx.notify();
                }
                SidebarEvent::VaultLocked => {
                    this.cleanup_unlocked_ui_state(cx);
                    this.broadcast_global_vault_lock(cx);
                    cx.notify();
                }
                SidebarEvent::VaultUnlocked => {
                    this.record_activity();
                    if let Some(ActiveOverlay::Tools { view, .. }) = &this.overlay {
                        let snap = this.sidebar.read(cx).snapshot().without_hosts();
                        view.update(cx, |tools, cx| tools.update_snapshot(snap, cx));
                    }
                    this.ensure_device_backup_registered(cx);
                    cx.notify();
                }
            },
        );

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
                if active {
                    // Check Auto-Lock immediately on wake/activation (wall-clock elapsed covers
                    // macOS sleep where monotonic `Instant` pauses).
                    this.check_vault_auto_lock(cx);
                } else {
                    let mut ui_dirty = false;
                    if this.show_tab_numbers {
                        this.show_tab_numbers = false;
                        ui_dirty = true;
                    }
                    if this.split_drag.take().is_some()
                        || this.dock_drag.take().is_some()
                        || this.tab_context_menu.take().is_some()
                    {
                        ui_dirty = true;
                    }
                    if this.app_menu_open {
                        this.app_menu_open = false;
                        this.app_menu_submenu = None;
                        ui_dirty = true;
                    }
                    if ui_dirty {
                        cx.notify();
                    }
                }
                if active {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab) {
                        if tab.has_bell || tab.has_activity || tab.finished_command.is_some() {
                            tab.has_bell = false;
                            tab.has_activity = false;
                            tab.finished_command = None;
                            cx.notify();
                        }
                        tab.for_each_view(&mut |view| {
                            view.update(cx, |v, cx| v.sync_window_focus(true, window, cx));
                        });
                    }
                } else {
                    // Clear focus across ALL tabs when window deactivates so no background tab
                    // retains stale `is_focused == true` (gating OSC 52 clipboard writes).
                    for tab in &this.tabs {
                        tab.for_each_view(&mut |view| {
                            view.update(cx, |v, cx| v.sync_window_focus(false, window, cx));
                        });
                    }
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
            closed_items: Vec::new(),
            active_tab: 0,
            show_tab_numbers: false,
            sidebar,
            _sidebar_subscription: sidebar_subscription,
            sidebar_open: false,
            forwards: Arc::new(PortForwardManager::new()),
            pane_forwards: HashMap::new(),
            setup_screen: None,
            overlay: None,
            mfa_modal: None,
            app_menu_open: false,
            app_menu_submenu: None,
            tab_context_menu: None,
            _tab_menu_task: None,
            split_drag: None,
            ssh_launch_target: SshLaunchTarget::NewTab,
            quit_prompt_open: false,
            confirmed_close: false,
            renaming_tab: None,
            rename_focus_handle: cx.focus_handle(),
            dock_drag: None,
            pane_bounds: Rc::new(RefCell::new(HashMap::new())),
            tab_bounds: Rc::new(RefCell::new(HashMap::new())),
            last_notification_at: None,
            last_activity: Instant::now(),
            last_activity_wall: SystemTime::now(),
            update_state: UpdateState::Idle,
            _update_task: None,
            _export_task: None,
            _auto_lock_task: auto_lock_task,
            window_id: Uuid::new_v4(),
            window_secure_id: Uuid::new_v4().as_u128() as u64,
            _activation_subscription: activation_subscription,
            _bounds_subscription: bounds_subscription,
            last_valid_window_bounds,
            last_display_uuid,
            last_window_title: None,
            _save_state_task: None,
            last_device_backup_at: None,
            mod_registry,
            mods_safe_mode: crate::ui_mods::is_boot_safe_mode(),
            mcp_approved_panes: std::collections::HashSet::new(),
            pending_mcp_approval: None,
            started_at: Instant::now(),
            _mod_anim_task: None,
            _customization_watcher: None,
            _customization_watch_task: None,
        };

        let weak_self = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let Some(entity) = weak_self.upgrade() else {
                return true;
            };
            entity.update(cx, |this, cx| this.handle_window_should_close(window, cx))
        });

        sync_native_window_appearance(window, workspace.theme.is_ui_dark());
        workspace.record_activity();
        workspace.sync_secure_keyboard_entry(window, cx);
        workspace.ensure_device_backup_registered(cx);
        workspace.sync_mod_animation_loop(window, cx);
        workspace.arm_customization_watcher(window, cx);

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

}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut _perf_guard = crate::perf::span("workspace.render");
        if crate::perf::is_enabled() {
            let tab_kind = self.tabs.get(self.active_tab).map_or("none", |t| {
                if t.is_sftp() {
                    "sftp"
                } else if t.is_settings() {
                    "settings"
                } else if t.is_connections() {
                    "connections"
                } else {
                    "terminal"
                }
            });
            _perf_guard.set_detail(format!("tab={tab_kind} tabs={}", self.tabs.len()));
        }
        let is_fullscreen = window.is_fullscreen();
        // On macOS, WindowServer draws the native 1px continuous-corner window rim automatically
        // via `sync_native_window_appearance`; draw a clean 1px fallback border on other OSes.
        let draw_manual_border = !cfg!(target_os = "macos") && !is_fullscreen;
        let window_border = self.theme.window_border();

        // Prune only stale pane/tab bounds without allocating HashSets on every render pass.
        {
            if !self.pane_bounds.borrow().is_empty() {
                let active_tab = self.tabs.get(self.active_tab);
                match active_tab.and_then(|t| {
                    if t.is_special() {
                        None
                    } else {
                        Some((t.zoomed_pane, t.root.as_ref()))
                    }
                }) {
                    None => self.pane_bounds.borrow_mut().clear(),
                    Some((Some(zoomed), _)) => {
                        self.pane_bounds.borrow_mut().retain(|id, _| *id == zoomed);
                    }
                    Some((None, Some(root))) => {
                        let leaf_ids = root.leaf_ids();
                        self.pane_bounds
                            .borrow_mut()
                            .retain(|id, _| leaf_ids.contains(id));
                    }
                    Some((None, None)) => self.pane_bounds.borrow_mut().clear(),
                }
            }

            if !self.tab_bounds.borrow().is_empty() {
                self.tab_bounds
                    .borrow_mut()
                    .retain(|id, _| self.tabs.iter().any(|t| t.id == *id));
            }
        }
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
        let pane_canvas_pad = if self.config.ui_layout.compact_mode {
            (self.config.ui_layout.pane_padding_px * 0.5).max(0.0)
        } else {
            self.config.ui_layout.pane_padding_px
        };
        let canvas_inset = if is_settings_active {
            0.0
        } else {
            pane_canvas_pad * 2.0
        };
        let tab_pos = self.config.ui_layout.tab_bar_position.as_str();
        let tab_bar_top = tab_pos == "top";
        let tab_bar_bottom = tab_pos == "bottom";
        let tab_bar_left = tab_pos == "left";
        let tab_bar_right = tab_pos == "right";
        let vertical_tab_w = if tab_bar_left || tab_bar_right {
            if self.config.ui_layout.compact_mode {
                (self.config.ui_layout.tab_rail_width_px - 28.0).max(140.0)
            } else {
                self.config.ui_layout.tab_rail_width_px
            }
        } else {
            0.0
        };
        let pane_avail_w = (f32::from(viewport.width)
            - sidebar_w
            - vertical_tab_w
            - border_inset
            - canvas_inset)
            .max(200.0);
        let horiz_tab_h = if tab_bar_top || tab_bar_bottom {
            self.theme.titlebar_height
        } else {
            0.0
        };
        let pane_avail_h =
            (f32::from(viewport.height) - horiz_tab_h - border_inset - canvas_inset).max(120.0);

        let mod_ctx = self.build_mod_render_context(window, cx);
        let bg_mods = self.render_mounted_mods(
            crate::ui_mods::ModMount::Background,
            &mod_ctx,
            window,
            cx,
        );
        let has_bg_mods = !bg_mods.is_empty();
        let top_bar_mods = self.render_mounted_mods(
            crate::ui_mods::ModMount::TopBar,
            &mod_ctx,
            window,
            cx,
        );
        let bottom_bar_mods = self.render_mounted_mods(
            crate::ui_mods::ModMount::BottomBar,
            &mod_ctx,
            window,
            cx,
        );
        let left_panel_mods = self.render_mounted_mods(
            crate::ui_mods::ModMount::LeftPanel,
            &mod_ctx,
            window,
            cx,
        );
        let right_panel_mods = self.render_mounted_mods(
            crate::ui_mods::ModMount::RightPanel,
            &mod_ctx,
            window,
            cx,
        );

        let active_pane_tree = self.tabs.get(self.active_tab).and_then(|tab| {
            if let Some(settings) = &tab.settings {
                return Some(settings.view.clone().into_any_element());
            }
            if let Some(sftp) = &tab.sftp {
                return Some(sftp.view.clone().into_any_element());
            }
            if let Some(connections) = &tab.connections {
                return Some(connections.view.clone().into_any_element());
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
                        Some(&mod_ctx),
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
                    Some(&mod_ctx),
                    cx,
                )
            })
        });
        let overlay = self.render_overlay();

        let mut terminal_slot = Some(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .overflow_hidden()
                .when(!is_settings_active, |el| {
                    let canvas_bg = if has_bg_mods {
                        self.theme
                            .pane_canvas_bg()
                            .opacity(self.config.ui_layout.terminal_bg_opacity * 0.65)
                    } else {
                        self.theme.pane_canvas_bg()
                    };
                    el.bg(canvas_bg).p(px(pane_canvas_pad))
                })
                .when_some(active_pane_tree, |container, tree| container.child(tree))
                .into_any_element(),
        );

        let use_custom_layout = !self.mods_safe_mode && self.mod_registry.custom_layout.is_some();
        let custom_root_el = if use_custom_layout {
            self.mod_registry.custom_layout.as_ref().map(|custom| {
                self.render_ui_node(
                    &custom.root,
                    &mod_ctx,
                    &mut terminal_slot,
                    0x9e37_79b9_7f4a_7c15,
                    Some(window),
                    cx,
                )
            })
        } else {
            None
        };

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(if has_bg_mods {
                self.theme.terminal_bg
            } else {
                self.theme.pane_canvas_bg()
            })
            .when(has_bg_mods, |root| {
                root.child(
                    div()
                        .absolute()
                        .inset_0()
                        .size_full()
                        .overflow_hidden()
                        .children(bg_mods),
                )
            })
            .when(draw_manual_border, |el| {
                el.border_1().border_color(window_border).overflow_hidden()
            })
            .on_mouse_move(cx.listener(|this, event, window, cx| {
                this.record_activity();
                this.on_split_mouse_move(event, window, cx);
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.record_activity();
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
                this.record_activity();
                if event.keystroke.key == "escape" {
                    if this.dock_drag.take().is_some() || this.tab_context_menu.take().is_some() {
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
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_split_mouse_up))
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
            .on_action(cx.listener(Self::on_toggle_session_logging))
            .on_action(cx.listener(|this, _: &crate::actions::ShowSshEventLog, w, cx| {
                if !this.has_any_modal() {
                    this.open_ssh_event_log(w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &crate::actions::RestartSession, w, cx| {
                if !this.has_any_modal() {
                    this.restart_active_session(w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &crate::actions::TriggerSshRekey, w, cx| {
                if !this.has_any_modal() {
                    this.trigger_active_ssh_rekey(w, cx);
                }
            }))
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
            .on_action(cx.listener(|this, _: &SelectTab1, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(0, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab2, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(1, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab3, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(2, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab4, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(3, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab5, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(4, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab6, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(5, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab7, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(6, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab8, w, cx| {
                if !this.has_any_modal() {
                    this.select_tab(7, w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &SelectTab9, w, cx| {
                if !this.has_any_modal() && !this.tabs.is_empty() {
                    this.select_tab(this.tabs.len() - 1, w, cx);
                }
            }))
            .on_action(cx.listener(Self::on_zoom_in))
            .on_action(cx.listener(Self::on_zoom_out))
            .on_action(cx.listener(Self::on_zoom_reset))
            .when(custom_root_el.is_none() && tab_bar_top, |root| {
                root.child(self.render_tab_bar(window, cx))
            })
            .children(top_bar_mods)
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
            .when_some(self.pending_mcp_approval.clone(), |root, req| {
                let approve_id = req.pane_id;
                let msg = format!(
                    "MCP agent requested {} on {} pane `{}` — approve access for this session?",
                    req.requested_action, req.pane_kind, req.pane_title
                );
                root.child(
                    div()
                        .id("mcp-approval-banner")
                        .flex_none()
                        .w_full()
                        .px(px(12.0))
                        .py(px(6.0))
                        .bg(rgba(0x38bdf824))
                        .border_b_1()
                        .border_color(rgba(0x38bdf877))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(10.0))
                        .font_family(self.ui_font_family.clone())
                        .text_size(px(11.5))
                        .text_color(self.theme.text_primary)
                        .child(msg)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("mcp-approve-session-btn")
                                        .px(px(9.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(self.theme.accent)
                                        .text_color(self.theme.accent_fg)
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.mcp_approved_panes.insert(approve_id);
                                                this.pending_mcp_approval = None;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Approve Session"),
                                )
                                .child(
                                    div()
                                        .id("mcp-deny-session-btn")
                                        .px(px(9.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(self.theme.tab_active_bg)
                                        .border_1()
                                        .border_color(self.theme.chrome_border)
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.pending_mcp_approval = None;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Deny"),
                                ),
                        ),
                )
            })
            .when(self.mods_safe_mode, |root| {
                root.child(
                    div()
                        .flex_none()
                        .w_full()
                        .px(px(12.0))
                        .py(px(5.0))
                        .bg(rgba(0xf59e0b22))
                        .border_b_1()
                        .border_color(rgba(0xf59e0b66))
                        .flex()
                        .items_center()
                        .justify_between()
                        .font_family(self.ui_font_family.clone())
                        .text_size(px(11.5))
                        .text_color(self.theme.text_primary)
                        .child("Safe Mode: live script mods and custom layout.json are paused.")
                        .child(
                            div()
                                .id("exit-mods-safe-mode-btn")
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .bg(self.theme.tab_active_bg)
                                .border_1()
                                .border_color(self.theme.chrome_border)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, window, cx| {
                                        this.mods_safe_mode = false;
                                        this.sync_mod_animation_loop(window, cx);
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Resume Mods"),
                        ),
                )
            })
            .child(if let Some(custom_el) = custom_root_el {
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(custom_el)
            } else {
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .when(tab_bar_left, |row| {
                        row.child(self.render_vertical_tab_bar(true, window, cx))
                    })
                    .children(left_panel_mods)
                    .when(self.sidebar_open, |row| row.child(self.sidebar.clone()))
                    .when_some(terminal_slot.take(), |row, canvas_el| row.child(canvas_el))
                    .children(right_panel_mods)
                    .when(tab_bar_right, |row| {
                        row.child(self.render_vertical_tab_bar(false, window, cx))
                    })
            })
            .children(bottom_bar_mods)
            .when(!use_custom_layout && tab_bar_bottom, |root| {
                root.child(self.render_tab_bar(window, cx))
            })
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
            .when_some(self.render_dock_drag_overlay(window, cx), |root, ov| {
                root.child(ov)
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
