//! Fjord desktop application entrypoint.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod actions;
mod command_palette;
mod connection_manager;
mod pane_tree;
mod quick_connect;
mod settings_modal;
mod setup_screen;
mod sftp_modal;
mod sidebar;
mod terminal_view;
mod theme;
mod tools_modal;
mod workspace;

use gpui::{
    App, Bounds, Menu, MenuItem, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, point,
    prelude::*, px, size,
};
use tracing_subscriber::EnvFilter;

use crate::actions::{
    ClearTerminal, ClosePane, CloseTab, Copy, Find, FocusNextPane, FocusPrevPane, ImportSshConfig,
    NewTab, NextTab, OpenCommandPalette, OpenConnectionManager, OpenSettings, OpenSftp, OpenTools,
    Paste, PrevTab, QuickConnect, Quit, SplitDown, SplitRight, SplitRightSsh, ToggleSidebar,
    ZoomIn, ZoomOut, ZoomReset,
};
use crate::workspace::Workspace;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx: &mut App| {
            actions::bind_keys(cx);
            cx.on_action(|_: &Quit, cx| cx.quit());
            configure_menus(cx);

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

            cx.open_window(options, |window, cx| {
                cx.new(|cx| Workspace::new(window, cx))
            })
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}

fn configure_menus(cx: &mut App) {
    cx.set_menus(vec![
        Menu {
            name: "Fjord".into(),
            items: vec![
                MenuItem::action("Settings…", OpenSettings),
                MenuItem::separator(),
                MenuItem::action("Quit Fjord", Quit),
            ],
            disabled: false,
        },
        Menu {
            name: "Shell".into(),
            items: vec![
                MenuItem::action("New Local Tab", NewTab),
                MenuItem::action("Connection Manager…", OpenConnectionManager),
                MenuItem::action("Quick Connect SSH…", QuickConnect),
                MenuItem::action("Command Palette…", OpenCommandPalette),
                MenuItem::separator(),
                MenuItem::action("Split Vertically (Right)", SplitRight),
                MenuItem::action("Split Horizontally (Down)", SplitDown),
                MenuItem::action("Split Right with SSH…", SplitRightSsh),
                MenuItem::action("Next Pane", FocusNextPane),
                MenuItem::action("Previous Pane", FocusPrevPane),
                MenuItem::action("Close Pane", ClosePane),
                MenuItem::separator(),
                MenuItem::action("SFTP File Browser…", OpenSftp),
                MenuItem::action("Snippets & Port Forwards…", OpenTools),
                MenuItem::action("Import ~/.ssh/config", ImportSshConfig),
                MenuItem::separator(),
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
