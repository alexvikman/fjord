//! Fjord desktop application entrypoint.

#![deny(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod actions;
mod command_palette;
mod connection_manager;
mod ipc;
mod mfa_modal;
mod native_menu;
mod pane_tree;
mod quick_connect;
mod security;
mod session_state;
mod settings_modal;
mod setup_screen;
mod sftp_modal;
mod sidebar;
mod terminal_view;
mod text_input;
mod theme;
mod tools_modal;
mod updater;
mod workspace;

use fjord_vault::{LocalAppConfig, VaultStore};
use gpui::{App, Menu, MenuItem, QuitMode, TitlebarOptions, WindowOptions, point, prelude::*, px, size};
use tracing_subscriber::EnvFilter;

use crate::actions::{
    CheckForUpdates, ClearTerminal, ClosePane, CloseTab, CloseWindow, Copy, EqualizeSplits,
    ExportScrollback, Find, FocusNextPane, FocusPrevPane, ImportSshConfig, MoveTabLeft,
    MoveTabRight, NewTab, NewWindow, NextTab, OpenCommandPalette, OpenConnectionManager,
    OpenSettings, OpenSftp, OpenTools, Paste, PrevTab, QuickConnect, Quit, RenameTab,
    ReopenClosedTab, ResetTerminal, SplitDown, SplitRight, SplitRightSsh, ToggleBroadcastInput,
    TogglePaneZoom, ToggleSidebar, ZoomIn, ZoomOut, ZoomReset,
};
use crate::ipc::{CliAction, DispatchedCommand, IpcServerHandle};
use crate::workspace::Workspace;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let initial_command = match ipc::parse_cli_args(std::env::args().skip(1)) {
        Ok(CliAction::LaunchGui) => None,
        Ok(CliAction::ShowHelp) => {
            print!("{}", ipc::cli_help_text());
            return;
        }
        Ok(CliAction::ShowVersion) => {
            println!("fjord {}", updater::current_version_label());
            return;
        }
        Ok(CliAction::Dispatch(cmd)) => match ipc::send_ipc_command(&cmd) {
            Ok(true) => return,
            Ok(false) => Some(cmd),
            Err(err) => {
                eprintln!("fjord: {err}");
                std::process::exit(1);
            }
        },
        Err(err) => {
            eprintln!("fjord: {err}");
            std::process::exit(2);
        }
    };

    updater::cleanup_stale_update_files();

    let (ipc_tx, ipc_rx) = async_channel::bounded::<DispatchedCommand>(64);
    let ipc_server = match ipc::start_ipc_server(ipc_tx.clone()) {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::debug!("Local IPC server not bound (another instance may own it): {err}");
            None
        }
    };

    let app = gpui_platform::application().with_quit_mode(QuitMode::LastWindowClosed);
    let url_tx = ipc_tx.clone();
    app.on_open_urls(move |urls| {
        for raw in urls {
            match ipc::parse_fjord_url(&raw) {
                Ok(cmd) => {
                    let _ = url_tx.try_send(DispatchedCommand::from_external_url(cmd));
                }
                Err(err) => {
                    tracing::warn!(url = %raw, "Ignoring invalid fjord:// URL: {err}");
                }
            }
        }
    });

    app.run(move |cx: &mut App| {
        let startup_config = LocalAppConfig::load();
        actions::bind_keys_with_overrides(cx, &startup_config.keybindings);
        cx.on_action(|_: &Quit, cx| {
            session_state::mark_app_quitting();
            security::set_secure_keyboard_entry(false);
            cx.quit();
        });
        cx.on_action(|_: &CloseWindow, cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, _| window.remove_window());
            } else {
                session_state::mark_app_quitting();
                security::set_secure_keyboard_entry(false);
                cx.quit();
            }
        });
        cx.on_action(|_: &NewWindow, cx| {
            let (_tx, rx) = async_channel::bounded::<DispatchedCommand>(1);
            let hint = session_state::latest_live_window_state();
            open_fjord_window(cx, None, rx, None, hint.as_ref(), None, true);
        });
        configure_menus(cx);

        let needs_setup = !startup_config.onboarding_completed
            && !VaultStore::open(&startup_config.vault_dir).exists();
        let mut saved_windows = session_state::load_app_state()
            .map(|s| s.windows)
            .unwrap_or_default();

        if !needs_setup && startup_config.restore_session_on_startup && !saved_windows.is_empty() {
            let primary_saved = saved_windows.remove(0);
            open_fjord_window(
                cx,
                initial_command,
                ipc_rx,
                ipc_server,
                Some(&primary_saved),
                Some(primary_saved.clone()),
                false,
            );
            for extra in saved_windows {
                let (_tx, rx) = async_channel::bounded::<DispatchedCommand>(1);
                open_fjord_window(cx, None, rx, None, Some(&extra), Some(extra.clone()), false);
            }
        } else {
            let primary_hint = saved_windows.into_iter().next();
            open_fjord_window(
                cx,
                initial_command,
                ipc_rx,
                ipc_server,
                primary_hint.as_ref(),
                None,
                false,
            );
        }
        cx.activate(true);
    });
}

/// Open a new Fjord desktop window with its own independent `Workspace`.
///
/// Uses `placement_hint` to place the window on its saved monitor (`display_id`) with clamped
/// bounds inside `visible_bounds()`, and optionally passes `saved_session` into `Workspace` to
/// restore tabs, split layouts, zoomed panes, sidebar state, and working directories.
pub fn open_fjord_window(
    cx: &mut App,
    initial_command: Option<DispatchedCommand>,
    ipc_rx: async_channel::Receiver<DispatchedCommand>,
    ipc_server: Option<IpcServerHandle>,
    placement_hint: Option<&session_state::SavedWindowState>,
    saved_session: Option<session_state::SavedWindowState>,
    offset_for_new_window: bool,
) {
    let placement =
        session_state::resolve_startup_window_placement(placement_hint, offset_for_new_window, cx);

    let options = WindowOptions {
        window_bounds: Some(placement.window_bounds),
        display_id: placement.display_id,
        window_min_size: Some(size(px(480.0), px(300.0))),
        titlebar: Some(TitlebarOptions {
            title: Some("Fjord".into()),
            appears_transparent: true,
            traffic_light_position: Some(point(px(13.0), px(12.0))),
        }),
        focus: true,
        show: true,
        ..Default::default()
    };

    let mut initial_cmd = initial_command;
    let mut server_slot = ipc_server;
    let mut session_slot = saved_session;
    cx.open_window(options, move |window, cx| {
        let cmd = initial_cmd.take();
        let server = server_slot.take();
        let session = session_slot.take();
        cx.new(|cx| Workspace::new(window, cmd, ipc_rx, server, session, cx))
    })
    .detach_and_log_err(cx);
}

fn configure_menus(cx: &mut App) {
    cx.set_menus(vec![
        Menu {
            name: "Fjord".into(),
            items: vec![
                MenuItem::action("Settings…", OpenSettings),
                MenuItem::action("Check for Updates…", CheckForUpdates),
                MenuItem::separator(),
                MenuItem::action("Quit Fjord", Quit),
            ],
            disabled: false,
        },
        Menu {
            name: "Shell".into(),
            items: vec![
                MenuItem::action("New Local Tab", NewTab),
                MenuItem::action("New Window", NewWindow),
                MenuItem::action("Reopen Closed Tab", ReopenClosedTab),
                MenuItem::separator(),
                MenuItem::submenu(Menu {
                    name: "Split Pane".into(),
                    items: vec![
                        MenuItem::action("Split Vertically (Right)", SplitRight),
                        MenuItem::action("Split Horizontally (Down)", SplitDown),
                        MenuItem::action("Split Right with SSH…", SplitRightSsh),
                        MenuItem::separator(),
                        MenuItem::action("Equalize Split Panes", EqualizeSplits),
                        MenuItem::action("Zoom / Unzoom Active Pane", TogglePaneZoom),
                        MenuItem::action("Toggle Broadcast Input", ToggleBroadcastInput),
                        MenuItem::separator(),
                        MenuItem::action("Next Pane", FocusNextPane),
                        MenuItem::action("Previous Pane", FocusPrevPane),
                        MenuItem::action("Close Pane", ClosePane),
                    ],
                    disabled: false,
                }),
                MenuItem::submenu(Menu {
                    name: "Tabs".into(),
                    items: vec![
                        MenuItem::action("Rename Active Tab…", RenameTab),
                        MenuItem::action("Move Tab Left", MoveTabLeft),
                        MenuItem::action("Move Tab Right", MoveTabRight),
                        MenuItem::separator(),
                        MenuItem::action("Next Tab", NextTab),
                        MenuItem::action("Previous Tab", PrevTab),
                    ],
                    disabled: false,
                }),
                MenuItem::separator(),
                MenuItem::action("Export Scrollback Log…", ExportScrollback),
                MenuItem::action("Close Tab", CloseTab),
            ],
            disabled: false,
        },
        Menu {
            name: "Connections".into(),
            items: vec![
                MenuItem::action("Connection Manager…", OpenConnectionManager),
                MenuItem::action("Quick Connect SSH…", QuickConnect),
                MenuItem::action("Command Palette…", OpenCommandPalette),
                MenuItem::action("Toggle Hosts Sidebar", ToggleSidebar),
                MenuItem::separator(),
                MenuItem::action("SFTP File Browser…", OpenSftp),
                MenuItem::action("Snippets & Port Forwards…", OpenTools),
                MenuItem::action("Import ~/.ssh/config", ImportSshConfig),
            ],
            disabled: false,
        },
        Menu {
            name: "Edit".into(),
            items: vec![
                MenuItem::action("Copy", Copy),
                MenuItem::action("Paste", Paste),
                MenuItem::separator(),
                MenuItem::action("Find in Terminal…", Find),
                MenuItem::action("Clear Screen & Scrollback", ClearTerminal),
                MenuItem::action("Reset Terminal State", ResetTerminal),
            ],
            disabled: false,
        },
        Menu {
            name: "View".into(),
            items: vec![
                MenuItem::action("Toggle Hosts Sidebar", ToggleSidebar),
                MenuItem::separator(),
                MenuItem::action("Zoom In", ZoomIn),
                MenuItem::action("Zoom Out", ZoomOut),
                MenuItem::action("Actual Size", ZoomReset),
            ],
            disabled: false,
        },
    ]);
}
