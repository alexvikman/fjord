//! Fjord desktop application entrypoint.

#![deny(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod actions;
mod command_palette;
mod connection_manager;
mod ipc;
mod mfa_modal;
mod pane_tree;
mod quick_connect;
mod security;
mod settings_modal;
mod setup_screen;
mod sftp_modal;
mod sidebar;
mod terminal_view;
mod theme;
mod tools_modal;
mod updater;
mod workspace;

use fjord_vault::LocalAppConfig;
use gpui::{
    App, Bounds, Menu, MenuItem, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, point,
    prelude::*, px, size,
};
use tracing_subscriber::EnvFilter;

use crate::actions::{
    CheckForUpdates, ClearTerminal, ClosePane, CloseTab, CloseWindow, Copy, ExportScrollback, Find,
    FocusNextPane, FocusPrevPane, ImportSshConfig, MoveTabLeft, MoveTabRight, NewTab, NewWindow,
    NextTab, OpenCommandPalette, OpenConnectionManager, OpenSettings, OpenSftp, OpenTools, Paste,
    PrevTab, QuickConnect, Quit, RenameTab, SplitDown, SplitRight, SplitRightSsh,
    ToggleBroadcastInput, TogglePaneZoom, ToggleSidebar, ZoomIn, ZoomOut, ZoomReset,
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
            security::set_secure_keyboard_entry(false);
            cx.quit();
        });
        cx.on_action(|_: &CloseWindow, cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, _| window.remove_window());
            } else {
                security::set_secure_keyboard_entry(false);
                cx.quit();
            }
        });
        cx.on_action(|_: &NewWindow, cx| {
            let (_tx, rx) = async_channel::bounded::<DispatchedCommand>(1);
            open_fjord_window(cx, None, rx, None);
        });
        configure_menus(cx);

        open_fjord_window(cx, initial_command, ipc_rx, ipc_server);
        cx.activate(true);
    });
}

/// Open a new Fjord desktop window with its own independent `Workspace`.
pub fn open_fjord_window(
    cx: &mut App,
    initial_command: Option<DispatchedCommand>,
    ipc_rx: async_channel::Receiver<DispatchedCommand>,
    ipc_server: Option<IpcServerHandle>,
) {
    let initial_size = size(px(1120.0), px(720.0));
    let bounds = Bounds::centered(None, initial_size, cx);

    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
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
    cx.open_window(options, move |window, cx| {
        let cmd = initial_cmd.take();
        let server = server_slot.take();
        cx.new(|cx| Workspace::new(window, cmd, ipc_rx, server, cx))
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
                MenuItem::action("Connection Manager…", OpenConnectionManager),
                MenuItem::action("Quick Connect SSH…", QuickConnect),
                MenuItem::action("Command Palette…", OpenCommandPalette),
                MenuItem::separator(),
                MenuItem::action("Split Vertically (Right)", SplitRight),
                MenuItem::action("Split Horizontally (Down)", SplitDown),
                MenuItem::action("Split Right with SSH…", SplitRightSsh),
                MenuItem::action("Zoom / Unzoom Active Pane", TogglePaneZoom),
                MenuItem::action("Toggle Broadcast Input", ToggleBroadcastInput),
                MenuItem::action("Next Pane", FocusNextPane),
                MenuItem::action("Previous Pane", FocusPrevPane),
                MenuItem::action("Close Pane", ClosePane),
                MenuItem::separator(),
                MenuItem::action("SFTP File Browser…", OpenSftp),
                MenuItem::action("Snippets & Port Forwards…", OpenTools),
                MenuItem::action("Import ~/.ssh/config", ImportSshConfig),
                MenuItem::action("Export Scrollback Log…", ExportScrollback),
                MenuItem::separator(),
                MenuItem::action("Rename Active Tab…", RenameTab),
                MenuItem::action("Move Tab Left", MoveTabLeft),
                MenuItem::action("Move Tab Right", MoveTabRight),
                MenuItem::action("Close Tab", CloseTab),
                MenuItem::action("Next Tab", NextTab),
                MenuItem::action("Previous Tab", PrevTab),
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
                MenuItem::action("Clear", ClearTerminal),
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
