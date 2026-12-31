//! Keyboard-first Command Palette (`Cmd+K` / `Ctrl+Shift+K`) for hosts, snippets, and actions.

use fjord_ssh::SshSignal;
use fjord_vault::{Snippet, VaultSnapshot};
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};
use uuid::Uuid;

use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

/// Action selected from the Command Palette.
#[derive(Debug, Clone)]
pub enum PaletteCommand {
    NewLocalTab,
    ReopenClosedTab,
    NewWindow,
    OpenConnectionManager,
    QuickConnectSsh,
    SplitRight,
    SplitDown,
    SplitRightSsh,
    EqualizeSplits,
    TogglePaneZoom,
    ToggleBroadcastInput,
    FocusNextPane,
    FocusPrevPane,
    ClosePane,
    RenameTab,
    OpenSettings,
    ToggleSharePaneWithMcp,
    OpenMcpActivityLog,
    OpenMcpSettings,
    RevokeAllMcp,
    CheckForUpdates,
    CopyDebugInfo,
    OpenLogsFolder,
    ExportPerfReport,
    OpenSftp,
    ShowSshEventLog,
    TriggerSshRekey,
    RestartSession,
    SendSshSignal(SshSignal),
    OpenSnippetsAndForwards,
    ImportSshConfig,
    ToggleSidebar,
    ToggleFullScreen,
    FindInTerminal,
    ClearTerminal,
    ResetTerminal,
    ExportScrollback,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ConnectHost(Uuid),
    RunSnippet(Snippet),
}

/// Events emitted by `CommandPalette`.
#[derive(Debug, Clone)]
pub enum PaletteEvent {
    Execute(PaletteCommand),
    Cancel,
}

struct PaletteEntry {
    category: &'static str,
    title: String,
    subtitle: String,
    search_key: String,
    command: PaletteCommand,
}

impl PaletteEntry {
    fn new(
        category: &'static str,
        title: impl Into<String>,
        subtitle: impl Into<String>,
        command: PaletteCommand,
    ) -> Self {
        let title = title.into();
        let subtitle = subtitle.into();
        let search_key = format!(
            "{} {} {}",
            category.to_lowercase(),
            title.to_lowercase(),
            subtitle.to_lowercase()
        );
        Self {
            category,
            title,
            subtitle,
            search_key,
            command,
        }
    }
}

/// Centered fuzzy-filterable command palette overlay.
pub struct CommandPalette {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    query: TextFieldState,
    selected_idx: usize,
    entries: Vec<PaletteEntry>,
}

impl EventEmitter<PaletteEvent> for CommandPalette {}

impl Focusable for CommandPalette {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl CommandPalette {
    pub fn new(
        theme: Theme,
        ui_font_family: SharedString,
        vault: Option<&VaultSnapshot>,
        has_active_ssh: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let mut entries = Vec::new();

        if let Some(snap) = vault {
            for host in &snap.hosts {
                entries.push(PaletteEntry::new(
                    "HOST",
                    host.name.clone(),
                    host.display_target(),
                    PaletteCommand::ConnectHost(host.id),
                ));
            }
            for snippet in &snap.snippets {
                entries.push(PaletteEntry::new(
                    "SNIPPET",
                    snippet.name.clone(),
                    snippet.command.trim().to_string(),
                    PaletteCommand::RunSnippet(snippet.clone()),
                ));
            }
        }

        entries.push(PaletteEntry::new(
            "ACTION",
            "Connection Manager",
            "Browse, save, edit, and organize SSH connections",
            PaletteCommand::OpenConnectionManager,
        ));
        entries.push(PaletteEntry::new(
            "ACTION",
            "Open Settings",
            "Configure themes, color schemes, fonts, vault sync, and SSH",
            PaletteCommand::OpenSettings,
        ));
        entries.push(PaletteEntry::new(
            "MCP",
            "Share / Revoke Active Pane with MCP",
            "Toggle timed MCP access for the currently focused terminal pane",
            PaletteCommand::ToggleSharePaneWithMcp,
        ));
        entries.push(PaletteEntry::new(
            "MCP",
            "MCP Activity & Shared Sessions",
            "View recent MCP tool calls, shared panes, and emergency kill switch",
            PaletteCommand::OpenMcpActivityLog,
        ));
        entries.push(PaletteEntry::new(
            "MCP",
            "MCP Server Settings",
            "Configure local MCP server policy and copy client JSON config",
            PaletteCommand::OpenMcpSettings,
        ));
        entries.push(PaletteEntry::new(
            "MCP",
            "Revoke All MCP Access",
            "Immediately stop active MCP operations and revoke all shared panes",
            PaletteCommand::RevokeAllMcp,
        ));
        entries.push(PaletteEntry::new(
            "ACTION",
            "Quick Connect SSH",
            "Connect using 1Password SSH Agent or password",
            PaletteCommand::QuickConnectSsh,
        ));
        entries.push(PaletteEntry::new(
            "ACTION",
            "New Local Terminal Tab",
            "Open a new local shell session",
            PaletteCommand::NewLocalTab,
        ));
        entries.push(PaletteEntry::new(
            "WINDOW",
            "New Window",
            "Open an independent Fjord window (Cmd+N)",
            PaletteCommand::NewWindow,
        ));
        entries.push(PaletteEntry::new(
            "TAB",
            "Rename Active Tab",
            "Set a custom label for the current tab (or double-click tab)",
            PaletteCommand::RenameTab,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Split Pane Right (Vertical)",
            "Open a local shell side-by-side in the current tab",
            PaletteCommand::SplitRight,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Split Pane Down (Horizontal)",
            "Open a local shell stacked below in the current tab",
            PaletteCommand::SplitDown,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Split Pane Right with SSH…",
            "Connect to an SSH server in a side-by-side split pane",
            PaletteCommand::SplitRightSsh,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Equalize Split Panes",
            "Reset all split dividers in this tab back to even 50/50 ratios",
            PaletteCommand::EqualizeSplits,
        ));
        entries.push(PaletteEntry::new(
            "TAB",
            "Reopen Closed Tab",
            "Restore the most recently closed local tab and its split layout",
            PaletteCommand::ReopenClosedTab,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Zoom / Unzoom Active Pane",
            "Temporarily expand the focused split pane to full tab size",
            PaletteCommand::TogglePaneZoom,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Toggle Broadcast Input",
            "Send typing and paste simultaneously to all panes in this tab",
            PaletteCommand::ToggleBroadcastInput,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Focus Next Pane",
            "Switch keyboard focus to the next split pane",
            PaletteCommand::FocusNextPane,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Focus Previous Pane",
            "Switch keyboard focus to the previous split pane",
            PaletteCommand::FocusPrevPane,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Close Active Pane",
            "Close the focused split pane (or tab if only one pane remains)",
            PaletteCommand::ClosePane,
        ));
        entries.push(PaletteEntry::new(
            "PANE",
            "Restart Active Session",
            "Reconnect SSH or spawn a fresh local shell in the active pane",
            PaletteCommand::RestartSession,
        ));
        if has_active_ssh {
            entries.push(PaletteEntry::new(
                "SSH",
                "Show SSH Event Log",
                "Inspect peer IP, host key fingerprint, auth, rekey, and channel events",
                PaletteCommand::ShowSshEventLog,
            ));
            entries.push(PaletteEntry::new(
                "SSH",
                "Trigger SSH Transport Rekey",
                "Force immediate SSH session key re-exchange (RFC 4253)",
                PaletteCommand::TriggerSshRekey,
            ));
            entries.push(PaletteEntry::new(
                "SSH",
                "Open SFTP File Browser",
                "Browse and download files from the active SSH server",
                PaletteCommand::OpenSftp,
            ));
            for (sig, desc) in [
                (SshSignal::Int, "Interrupt remote foreground process (RFC 4254)"),
                (SshSignal::Term, "Request graceful termination of remote process (RFC 4254)"),
                (SshSignal::Kill, "Force-kill remote process immediately (RFC 4254)"),
                (SshSignal::Hup, "Send hangup / reload signal to remote process (RFC 4254)"),
                (SshSignal::Quit, "Send quit signal to remote process (RFC 4254)"),
                (SshSignal::Usr1, "Send user-defined signal 1 to remote process (RFC 4254)"),
                (SshSignal::Usr2, "Send user-defined signal 2 to remote process (RFC 4254)"),
            ] {
                entries.push(PaletteEntry::new(
                    "SSH",
                    format!("Send {}", sig.as_name()),
                    desc,
                    PaletteCommand::SendSshSignal(sig),
                ));
            }
        }
        entries.push(PaletteEntry::new(
            "VAULT",
            "Snippets & Port Forwards",
            "Manage encrypted snippets and SSH port-forwarding tunnels",
            PaletteCommand::OpenSnippetsAndForwards,
        ));
        entries.push(PaletteEntry::new(
            "VAULT",
            "Import ~/.ssh/config",
            "Import host definitions from OpenSSH config into your vault",
            PaletteCommand::ImportSshConfig,
        ));
        entries.push(PaletteEntry::new(
            "APP",
            "Check for Updates",
            "Check GitHub Releases for a newer version of Fjord",
            PaletteCommand::CheckForUpdates,
        ));
        entries.push(PaletteEntry::new(
            "DEBUG",
            "Copy Debug Info",
            "Copy privacy-safe version, OS, display, theme, and session diagnostics for bug reports",
            PaletteCommand::CopyDebugInfo,
        ));
        entries.push(PaletteEntry::new(
            "DEBUG",
            "Open Logs Folder",
            "Reveal fjord.log, crash reports, and perf.jsonl in Finder / Explorer",
            PaletteCommand::OpenLogsFolder,
        ));
        entries.push(PaletteEntry::new(
            "DEBUG",
            "Export Performance Report…",
            "Save a Markdown summary of recorded frame timings and spikes from perf.jsonl",
            PaletteCommand::ExportPerfReport,
        ));
        entries.push(PaletteEntry::new(
            "VIEW",
            "Toggle Hosts Sidebar",
            "Show or hide the encrypted hosts panel",
            PaletteCommand::ToggleSidebar,
        ));
        entries.push(PaletteEntry::new(
            "VIEW",
            "Toggle Full Screen",
            "Enter or exit full screen mode",
            PaletteCommand::ToggleFullScreen,
        ));
        entries.push(PaletteEntry::new(
            "SHELL",
            "Find in Terminal",
            "Search scrollback history with regex & case toggles (Cmd+F)",
            PaletteCommand::FindInTerminal,
        ));
        entries.push(PaletteEntry::new(
            "SHELL",
            "Clear Terminal & Scrollback",
            "Clear visible output and scrollback history, then redraw prompt",
            PaletteCommand::ClearTerminal,
        ));
        entries.push(PaletteEntry::new(
            "SHELL",
            "Reset Terminal State (RIS)",
            "Recover from stuck mouse reporting, alternate screen, or garbled modes",
            PaletteCommand::ResetTerminal,
        ));
        entries.push(PaletteEntry::new(
            "SHELL",
            "Export Scrollback Log…",
            "Save the active terminal history to a text file",
            PaletteCommand::ExportScrollback,
        ));
        entries.push(PaletteEntry::new(
            "VIEW",
            "Zoom In",
            "Increase terminal font size",
            PaletteCommand::ZoomIn,
        ));
        entries.push(PaletteEntry::new(
            "VIEW",
            "Zoom Out",
            "Decrease terminal font size",
            PaletteCommand::ZoomOut,
        ));
        entries.push(PaletteEntry::new(
            "VIEW",
            "Reset Font Zoom",
            "Restore default terminal font size",
            PaletteCommand::ZoomReset,
        ));

        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            query: TextFieldState::new(),
            selected_idx: 0,
            entries,
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let q = self.query.text().trim().to_lowercase();
        if q.is_empty() {
            return (0..self.entries.len()).take(12).collect();
        }
        let terms: Vec<&str> = q.split_whitespace().collect();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| terms.iter().all(|term| entry.search_key.contains(term)))
            .map(|(idx, _)| idx)
            .take(12)
            .collect()
    }

    fn execute_selected(&mut self, cx: &mut Context<Self>) {
        let indices = self.filtered_indices();
        if indices.is_empty() {
            return;
        }
        let selected = self.selected_idx.min(indices.len() - 1);
        if let Some(&entry_idx) = indices.get(selected) {
            let cmd = self.entries[entry_idx].command.clone();
            cx.emit(PaletteEvent::Execute(cmd));
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();

        match key {
            "escape" => {
                cx.emit(PaletteEvent::Cancel);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                self.execute_selected(cx);
                cx.stop_propagation();
                return;
            }
            "down" => {
                let len = self.filtered_indices().len();
                if len > 0 {
                    self.selected_idx = (self.selected_idx + 1) % len;
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            "up" => {
                let len = self.filtered_indices().len();
                if len > 0 {
                    self.selected_idx = if self.selected_idx == 0 {
                        len - 1
                    } else {
                        self.selected_idx - 1
                    };
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        let outcome = self.query.handle_key_down(event, false, cx);
        if outcome.handled {
            if outcome.text_changed {
                self.selected_idx = 0;
            }
            cx.notify();
            cx.stop_propagation();
        }
    }
}

impl Render for CommandPalette {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let indices = self.filtered_indices();
        let has_results = !indices.is_empty();
        let selected = self.selected_idx.min(indices.len().saturating_sub(1));
        let weak = cx.entity().downgrade();

        let mut rows = Vec::with_capacity(indices.len());
        for (visible_pos, entry_idx) in indices.into_iter().enumerate() {
            let entry = &self.entries[entry_idx];
            let is_selected = visible_pos == selected;
            let cmd = entry.command.clone();
            let row_theme = theme.clone();
            let badge_color = match entry.category {
                "HOST" | "SSH" => theme.accent,
                "SNIPPET" => theme.status_active,
                _ => theme.text_muted,
            };

            rows.push(
                div()
                    .id(("palette-row", entry_idx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(if is_selected {
                        row_theme.button_hover_bg
                    } else {
                        gpui::transparent_black()
                    })
                    .cursor_pointer()
                    .hover(|h| h.bg(row_theme.tab_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |_, _, _, cx| {
                            cx.emit(PaletteEvent::Execute(cmd.clone()));
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(row_theme.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(entry.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(row_theme.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(entry.subtitle.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .bg(row_theme.chrome_bg)
                            .text_size(px(9.5))
                            .text_color(badge_color)
                            .child(entry.category),
                    ),
            );
        }

        div()
            .id("palette-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(rgba(0x090b10a8))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(72.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("palette-card")
                    .occlude()
                    .w(px(520.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.focus_handle.focus(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    // Search bar
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .h(px(44.0))
                            .px(px(14.0))
                            .border_b_1()
                            .border_color(theme.modal_border())
                            .text_size(px(13.5))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .flex_1()
                                    .overflow_hidden()
                                    .child(div().text_color(theme.accent).child("⌘"))
                                    .child(div().flex_1().min_w_0().child(render_text_field(
                                        "palette-search-input",
                                        &self.query,
                                        "Type a host, snippet, or command...",
                                        true,
                                        TextFieldStyle {
                                            font_family: self.ui_font_family.clone(),
                                            font_size: px(13.5),
                                            height: px(32.0),
                                            padding_x: px(2.0),
                                            radius: px(4.0),
                                            bg: gpui::transparent_black(),
                                            border: gpui::transparent_black(),
                                            focused_border: gpui::transparent_black(),
                                            text_color: theme.text_primary,
                                            placeholder_color: theme.text_muted,
                                            caret_color: theme.accent,
                                            selection_bg: theme.accent.opacity(0.32),
                                            masked: false,
                                        },
                                        move |window, cx| {
                                            if let Some(entity) = weak.upgrade() {
                                                entity.update(cx, |this, cx| {
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                });
                                            }
                                        },
                                    ))),
                            )
                            .child(
                                div()
                                    .id("palette-close-btn")
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(13.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|_, _, _, cx| {
                                            cx.emit(PaletteEvent::Cancel);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    )
                    // Results list
                    .child(
                        div()
                            .p(px(6.0))
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .children(rows)
                            .when(!has_results, |el| {
                                el.child(
                                    div()
                                        .px(px(12.0))
                                        .py(px(16.0))
                                        .text_size(px(12.0))
                                        .text_color(theme.text_muted)
                                        .child("No matching hosts, snippets, or commands."),
                                )
                            }),
                    )
                    // Footer hint
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(8.0))
                            .rounded_b(px(9.0))
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .bg(theme.chrome_bg)
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child("↑↓ Navigate · Enter Run · Esc Close")
                            .child("Fjord Command Palette"),
                    ),
            )
    }
}
