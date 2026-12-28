//! Fjord desktop application entrypoint.

#![deny(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod actions;
mod command_palette;
mod connection_manager;
mod diagnostics;
mod ipc;
mod mcp;
mod mfa_modal;
mod native_menu;
mod pane_tree;
mod perf;
#[cfg(feature = "probe")]
mod probe;
mod quick_connect;
mod security;
mod session_state;
mod settings;
mod setup_screen;
mod sftp;
mod sidebar;
mod ssh_event_log_modal;
mod terminal_view;
mod text_input;
mod theme;
mod tools_modal;
mod updater;
mod windows_shell;
mod workspace;

use std::sync::Arc;

use fjord_ssh::ssh::{
    HostKeyPrompt, KeyboardInteractivePrompt, set_host_key_prompt_handler,
    set_keyboard_interactive_handler, set_password_save_handler,
};
use fjord_vault::{LocalAppConfig, VaultStore};
use gpui::{
    App, Menu, MenuItem, PromptButton, PromptLevel, QuitMode, TitlebarOptions, WindowHandle,
    WindowOptions, point, prelude::*, px, size,
};
use tracing::warn;

use crate::actions::{
    CheckForUpdates, ClearTerminal, ClosePane, CloseTab, CloseWindow, Copy, EqualizeSplits,
    ExportScrollback, Find, FocusNextPane, FocusPrevPane, ImportSshConfig, MoveTabLeft,
    MoveTabRight, NewTab, NewWindow, NextTab, OpenCommandPalette, OpenConnectionManager,
    OpenSettings, OpenSftp, OpenTools, Paste, PrevTab, QuickConnect, Quit, RenameTab,
    ReopenClosedTab, ResetTerminal, SplitDown, SplitRight, SplitRightSsh, ToggleBroadcastInput,
    ToggleFullScreen, TogglePaneZoom, ToggleSidebar, ZoomIn, ZoomOut, ZoomReset,
};
use crate::ipc::{CliAction, DispatchedCommand};
use crate::workspace::Workspace;

fn target_workspace_window(cx: &App) -> Option<WindowHandle<Workspace>> {
    cx.active_window()
        .and_then(|w| w.downcast::<Workspace>())
        .or_else(|| {
            cx.windows()
                .into_iter()
                .find_map(|w| w.downcast::<Workspace>())
        })
}

fn main() {
    let raw_cli_args: Vec<String> = std::env::args().skip(1).collect();

    // Built-in stdio MCP bridge (`fjord-app mcp`): talks to the running Fjord instance over
    // Fjord's isolated user-private MCP socket without initializing GPUI.
    if raw_cli_args.first().map(String::as_str) == Some("mcp") && raw_cli_args.len() == 1 {
        let code = mcp::transport::run_stdio_bridge();
        std::process::exit(code);
    }

    // Headless probe / self-check mode (`fjord-app --probe [options]`), compiled only with `--features probe`.
    #[cfg(feature = "probe")]
    if raw_cli_args.iter().any(|a| a == "--probe") {
        let code = probe::run_cli(&raw_cli_args);
        std::process::exit(code);
    }

    diagnostics::init_logging();
    diagnostics::install_panic_hook();

    perf::init();
    let profile_flag = raw_cli_args.iter().any(|a| a == "--profile");
    if profile_flag {
        perf::set_enabled(true);
    }
    let startup_t0 = std::time::Instant::now();

    let filtered_cli_args: Vec<String> = raw_cli_args
        .into_iter()
        .filter(|a| a != "--profile")
        .collect();

    let initial_command = match ipc::parse_cli_args(filtered_cli_args) {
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
    native_menu::cleanup_stale_temp_dirs();

    let (ipc_tx, ipc_rx) = async_channel::bounded::<DispatchedCommand>(64);
    let ipc_server = match ipc::start_ipc_server(ipc_tx.clone()) {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::debug!("Local IPC server not bound (another instance may own it): {err}");
            None
        }
    };

    let startup_config = {
        let _g = perf::span_with_threshold("startup.config_load", 20_000);
        LocalAppConfig::load()
    };
    let mcp_broker = mcp::broker::global_broker();
    mcp_broker.update_config(mcp::McpPolicyConfig {
        enabled: startup_config.mcp_enabled,
        default_grant_mins: startup_config.mcp_default_grant_mins,
        allow_local_sessions: startup_config.mcp_allow_local_sessions,
        allow_readonly_auto_approve: startup_config.mcp_allow_readonly_auto_approve,
        vault_dir: startup_config.vault_dir.clone(),
    });
    let mcp_server = if startup_config.mcp_enabled {
        match mcp::transport::start_mcp_server(Arc::clone(&mcp_broker)) {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::debug!("Local MCP server not bound (another instance may own it): {err}");
                None
            }
        }
    } else {
        None
    };
    if startup_config.perf_profiler_enabled {
        perf::set_enabled(true);
    }
    theme::init_macos_thin_strokes(startup_config.macos_thin_strokes);
    if perf::is_enabled() {
        perf::record_us(
            "startup.pre_run",
            startup_t0.elapsed().as_micros() as u64,
            50_000,
            perf::log_path().map(|p| format!("log={}", diagnostics::shorten_path_for_debug(p))),
        );
    }

    let app = gpui_platform::application().with_quit_mode(QuitMode::LastWindowClosed);
    let url_tx = ipc_tx.clone();
    app.on_open_urls(move |urls| {
        for raw in urls {
            match ipc::parse_fjord_url(&raw) {
                Ok(cmd) => {
                    let _ = url_tx.try_send(DispatchedCommand::from_external_url(cmd));
                }
                Err(err) => {
                    tracing::warn!("Ignoring invalid fjord:// URL: {err}");
                }
            }
        }
    });

    app.run(move |cx: &mut App| {
        actions::bind_keys_with_overrides(cx, &startup_config.keybindings);
        cx.on_action(|_: &Quit, cx| {
            session_state::mark_app_quitting();
            security::set_secure_keyboard_entry(false);
            perf::flush();
            diagnostics::flush_app_log();
            cx.quit();
        });
        cx.on_action(|_: &CloseWindow, cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, _| window.remove_window());
            } else {
                session_state::mark_app_quitting();
                security::set_secure_keyboard_entry(false);
                perf::flush();
                diagnostics::flush_app_log();
                cx.quit();
            }
        });
        cx.on_action(|_: &NewWindow, cx| {
            let hint = session_state::latest_live_window_state();
            open_fjord_window(cx, None, hint.as_ref(), None, true);
        });
        cx.on_action(|_: &ToggleFullScreen, cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, _| window.toggle_fullscreen());
            }
        });
        configure_menus(cx);

        // App-level MCP UI event, socket lifecycle, and approval router.
        let mcp_ui_rx = mcp_broker.subscribe_ui();
        let mcp_broker_task = Arc::clone(&mcp_broker);
        cx.spawn(async move |cx| {
            let mut mcp_server = mcp_server;
            while mcp_ui_rx.recv().await.is_ok() {
                // Bind or tear down the private MCP socket strictly in sync with `mcp_enabled`.
                let want_enabled = mcp_broker_task.config().enabled;
                if want_enabled && mcp_server.is_none() {
                    mcp_server =
                        mcp::transport::start_mcp_server(Arc::clone(&mcp_broker_task)).ok();
                } else if !want_enabled && mcp_server.is_some() {
                    mcp_server = None;
                }
                cx.update(|cx| {
                    let broker = mcp::broker::global_broker();
                    // Refresh shared-pane badges and dismiss stale MCP modals across all windows.
                    let mut already_showing_id = None;
                    for handle in cx.windows() {
                        if let Some(ws_handle) = handle.downcast::<Workspace>() {
                            let _ = ws_handle.update(cx, |ws, window, cx| {
                                if let Some(active_id) = ws.active_mcp_approval_id(cx) {
                                    if !broker.is_approval_pending(active_id) {
                                        ws.dismiss_stale_mcp_approval(window, cx);
                                    } else {
                                        already_showing_id = Some(active_id);
                                    }
                                }
                                cx.notify();
                            });
                        }
                    }
                    if let Some((approval_id, client_label, kind)) = broker.peek_pending_approval()
                        && already_showing_id != Some(approval_id)
                        && let Some(target) = target_workspace_window(cx)
                    {
                        let _ = target.update(cx, |ws, window, cx| {
                            ws.show_mcp_approval(approval_id, client_label, kind, window, cx);
                        });
                    }
                });
            }
        })
        .detach();

        // App-level IPC, `fjord://` URL, SSH host-key, MFA, and opt-in password-save routers.
        // Keeping these at app scope ensures closing Window 1 never tears down the IPC socket or
        // breaks SSH prompts in any remaining window, and always targets the active window.
        cx.spawn(async move |cx| {
            let _ipc_server = ipc_server;
            while let Ok(cmd) = ipc_rx.recv().await {
                cx.update(|cx| {
                    if let Some(handle) = target_workspace_window(cx) {
                        let _ = handle.update(cx, |ws, window, cx| {
                            ws.handle_ipc_command(cmd, window, cx);
                        });
                    } else {
                        let hint = session_state::latest_live_window_state();
                        open_fjord_window(cx, Some(cmd), hint.as_ref(), None, false);
                    }
                });
            }
        })
        .detach();

        let (hk_tx, hk_rx) = async_channel::bounded::<HostKeyPrompt>(8);
        set_host_key_prompt_handler(Some(Arc::new(move |prompt| {
            if hk_tx.try_send(prompt).is_err() {
                warn!("SSH host key prompt queue full; rejecting connection");
            }
        })));
        cx.spawn(async move |cx| {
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
                let answer_rx = cx.update(|cx| {
                    let handle = target_workspace_window(cx)?;
                    handle
                        .update(cx, |_ws, window, cx| {
                            cx.activate(true);
                            window.activate_window();
                            window.prompt(
                                PromptLevel::Warning,
                                "Trust new SSH host key?",
                                Some(&detail),
                                &[
                                    PromptButton::cancel("Reject"),
                                    PromptButton::ok("Trust & Save"),
                                ],
                                cx,
                            )
                        })
                        .ok()
                });
                let accepted = match answer_rx {
                    Some(rx) => matches!(rx.await, Ok(1)),
                    None => false,
                };
                prompt.respond(accepted);
            }
        })
        .detach();

        let (mfa_tx, mfa_rx) = async_channel::bounded::<KeyboardInteractivePrompt>(8);
        set_keyboard_interactive_handler(Some(Arc::new(move |prompt| {
            if mfa_tx.try_send(prompt).is_err() {
                warn!("SSH keyboard-interactive prompt queue full; rejecting challenge");
            }
        })));
        cx.spawn(async move |cx| {
            // Serialize MFA/password modals one at a time so a concurrent SSH connection can
            // never clobber an active `MfaModal` mid-keystroke and capture keystrokes meant for
            // another host.
            while let Ok(prompt) = mfa_rx.recv().await {
                let done_rx = cx.update(|cx| {
                    let handle = target_workspace_window(cx)?;
                    handle
                        .update(cx, |ws, window, cx| {
                            cx.activate(true);
                            window.activate_window();
                            ws.show_mfa_prompt(prompt, window, cx)
                        })
                        .ok()
                });
                if let Some(rx) = done_rx {
                    let _ = rx.recv().await;
                }
            }
        })
        .detach();

        let (save_pwd_tx, save_pwd_rx) =
            async_channel::bounded::<(String, u16, String, zeroize::Zeroizing<String>)>(8);
        set_password_save_handler(Some(Arc::new(move |host, port, username, password| {
            if save_pwd_tx.try_send((host, port, username, password)).is_err() {
                warn!("SSH password-save channel full; skipping vault update");
            }
        })));
        cx.spawn(async move |cx| {
            while let Ok((host, port, username, password)) = save_pwd_rx.recv().await {
                cx.update(|cx| {
                    let target = target_workspace_window(cx).filter(|h| {
                        h.read_with(cx, |ws, cx| ws.is_vault_unlocked(cx))
                            .unwrap_or(false)
                    }).or_else(|| {
                        cx.windows().into_iter().find_map(|w| {
                            let h = w.downcast::<Workspace>()?;
                            h.read_with(cx, |ws, cx| ws.is_vault_unlocked(cx))
                                .unwrap_or(false)
                                .then_some(h)
                        })
                    }).or_else(|| target_workspace_window(cx));
                    if let Some(handle) = target {
                        let _ = handle.update(cx, |ws, _window, cx| {
                            ws.save_host_password_to_vault(host, port, username, password, cx);
                        });
                    }
                });
            }
        })
        .detach();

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
                Some(&primary_saved),
                Some(primary_saved.clone()),
                false,
            );
            for extra in saved_windows {
                open_fjord_window(cx, None, Some(&extra), Some(extra.clone()), false);
            }
        } else {
            let primary_hint = saved_windows.into_iter().next();
            open_fjord_window(
                cx,
                initial_command,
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
        // Claim titlebar drag on macOS so dragging tab pills reorders/docks tabs instead of
        // moving the window (empty titlebar spacer invokes `window.start_window_move()` explicitly).
        app_owns_titlebar_drag: true,
        focus: true,
        show: true,
        ..Default::default()
    };

    let mut initial_cmd = initial_command;
    let mut session_slot = saved_session;
    cx.open_window(options, move |window, cx| {
        let cmd = initial_cmd.take();
        let session = session_slot.take();
        cx.new(|cx| Workspace::new(window, cmd, session, cx))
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
                MenuItem::action("Toggle Full Screen", ToggleFullScreen),
                MenuItem::separator(),
                MenuItem::action("Zoom In", ZoomIn),
                MenuItem::action("Zoom Out", ZoomOut),
                MenuItem::action("Actual Size", ZoomReset),
            ],
            disabled: false,
        },
    ]);
}
