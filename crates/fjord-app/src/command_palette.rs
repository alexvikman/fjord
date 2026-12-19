//! Keyboard-first Command Palette (`Cmd+K` / `Ctrl+K`) for hosts, snippets, and actions.

use fjord_vault::{HostProfile, Snippet, VaultSnapshot};
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};

use crate::theme::Theme;

/// Action selected from the Command Palette.
#[derive(Debug, Clone)]
pub enum PaletteCommand {
    NewLocalTab,
    QuickConnectSsh,
    OpenSftp,
    OpenSnippetsAndForwards,
    ImportSshConfig,
    ToggleSidebar,
    ClearTerminal,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ConnectHost(HostProfile),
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
    command: PaletteCommand,
}

/// Centered fuzzy-filterable command palette overlay.
pub struct CommandPalette {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    query: String,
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
                entries.push(PaletteEntry {
                    category: "HOST",
                    title: host.name.clone(),
                    subtitle: host.display_target(),
                    command: PaletteCommand::ConnectHost(host.clone()),
                });
            }
            for snippet in &snap.snippets {
                entries.push(PaletteEntry {
                    category: "SNIPPET",
                    title: snippet.name.clone(),
                    subtitle: snippet.command.trim().to_string(),
                    command: PaletteCommand::RunSnippet(snippet.clone()),
                });
            }
        }

        entries.push(PaletteEntry {
            category: "ACTION",
            title: "Quick Connect SSH".to_string(),
            subtitle: "Connect using 1Password SSH Agent or password".to_string(),
            command: PaletteCommand::QuickConnectSsh,
        });
        entries.push(PaletteEntry {
            category: "ACTION",
            title: "New Local Terminal Tab".to_string(),
            subtitle: "Open a new local shell session".to_string(),
            command: PaletteCommand::NewLocalTab,
        });
        if has_active_ssh {
            entries.push(PaletteEntry {
                category: "SSH",
                title: "Open SFTP File Browser".to_string(),
                subtitle: "Browse and download files from the active SSH server".to_string(),
                command: PaletteCommand::OpenSftp,
            });
        }
        entries.push(PaletteEntry {
            category: "VAULT",
            title: "Snippets & Port Forwards".to_string(),
            subtitle: "Manage encrypted snippets and SSH port-forwarding tunnels".to_string(),
            command: PaletteCommand::OpenSnippetsAndForwards,
        });
        entries.push(PaletteEntry {
            category: "VAULT",
            title: "Import ~/.ssh/config".to_string(),
            subtitle: "Import host definitions from OpenSSH config into your vault".to_string(),
            command: PaletteCommand::ImportSshConfig,
        });
        entries.push(PaletteEntry {
            category: "VIEW",
            title: "Toggle Hosts Sidebar".to_string(),
            subtitle: "Show or hide the encrypted hosts panel".to_string(),
            command: PaletteCommand::ToggleSidebar,
        });
        entries.push(PaletteEntry {
            category: "SHELL",
            title: "Clear Terminal".to_string(),
            subtitle: "Redraw the active terminal prompt".to_string(),
            command: PaletteCommand::ClearTerminal,
        });
        entries.push(PaletteEntry {
            category: "VIEW",
            title: "Zoom In".to_string(),
            subtitle: "Increase terminal font size".to_string(),
            command: PaletteCommand::ZoomIn,
        });
        entries.push(PaletteEntry {
            category: "VIEW",
            title: "Zoom Out".to_string(),
            subtitle: "Decrease terminal font size".to_string(),
            command: PaletteCommand::ZoomOut,
        });
        entries.push(PaletteEntry {
            category: "VIEW",
            title: "Reset Font Zoom".to_string(),
            subtitle: "Restore default terminal font size".to_string(),
            command: PaletteCommand::ZoomReset,
        });

        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            query: String::new(),
            selected_idx: 0,
            entries,
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let q = self.query.trim().to_lowercase();
        if q.is_empty() {
            return (0..self.entries.len()).take(12).collect();
        }
        let terms: Vec<&str> = q.split_whitespace().collect();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                let hay = format!(
                    "{} {} {}",
                    entry.category.to_lowercase(),
                    entry.title.to_lowercase(),
                    entry.subtitle.to_lowercase()
                );
                terms.iter().all(|term| hay.contains(term))
            })
            .map(|(idx, _)| idx)
            .take(12)
            .collect()
    }

    fn execute_selected(&mut self, cx: &mut Context<Self>) {
        let indices = self.filtered_indices();
        if let Some(&entry_idx) = indices.get(self.selected_idx) {
            let cmd = self.entries[entry_idx].command.clone();
            cx.emit(PaletteEvent::Execute(cmd));
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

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
            "backspace" => {
                if mods.platform || mods.control {
                    self.query.clear();
                } else {
                    self.query.pop();
                }
                self.selected_idx = 0;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if mods.platform || mods.control {
            return;
        }

        if let Some(ch) = event.keystroke.key_char.as_deref() {
            if !ch.is_empty() && !ch.chars().all(|c| c.is_control()) {
                self.query.push_str(ch);
                self.selected_idx = 0;
                cx.notify();
                cx.stop_propagation();
            }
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
        let selected = self.selected_idx.min(indices.len().saturating_sub(1));
        let query_empty = self.query.is_empty();
        let query_text: SharedString = self.query.clone().into();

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
                cx.listener(|_, _, _, cx| {
                    cx.emit(PaletteEvent::Cancel);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("palette-card")
                    .occlude()
                    .w(px(520.0))
                    .rounded(px(10.0))
                    .bg(theme.tab_active_bg)
                    .border_1()
                    .border_color(theme.tab_border)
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
                            .gap(px(8.0))
                            .h(px(44.0))
                            .px(px(14.0))
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .text_size(px(13.5))
                            .child(div().text_color(theme.accent).child("⌘"))
                            .when(query_empty, |el| {
                                el.child(div().w(px(1.5)).h(px(16.0)).bg(theme.accent))
                                    .child(
                                        div()
                                            .text_color(theme.text_muted)
                                            .child("Type a host, snippet, or command..."),
                                    )
                            })
                            .when(!query_empty, |el| {
                                el.child(div().text_color(theme.text_primary).child(query_text))
                                    .child(div().w(px(1.5)).h(px(16.0)).bg(theme.accent))
                            }),
                    )
                    // Results list
                    .child(
                        div()
                            .p(px(6.0))
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .children(rows)
                            .when(self.filtered_indices().is_empty(), |el| {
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
