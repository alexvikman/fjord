//! Full-window first-run Setup / Welcome screen for Fjord.

use fjord_ssh::agent::{AgentStatus, detect_agent_status};
use fjord_vault::{LocalAppConfig, VaultStore, expand_user_path};
use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    PathPromptOptions, ScrollHandle, SharedString, Task, Window, div, prelude::*, px, rgb,
};
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{ColorScheme, Theme, UI_THEMES};

/// Events emitted by `SetupScreen` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum SetupEvent {
    /// Live preview whenever the user picks a window theme or terminal color scheme during setup.
    ThemeChanged {
        ui_theme_id: String,
        color_scheme_id: String,
    },
    /// User completed or skipped onboarding; transition into the main terminal workspace.
    Complete {
        config: Box<LocalAppConfig>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveInput {
    SyncFolder,
    Passphrase,
}

/// Centered full-window first-run onboarding screen.
pub struct SetupScreen {
    theme: Theme,
    ui_font_family: SharedString,
    schemes: Vec<ColorScheme>,
    focus_handle: FocusHandle,
    scroll_handle: ScrollHandle,
    needs_initial_focus: bool,

    config: LocalAppConfig,
    agent_status: AgentStatus,
    sync_path_buf: String,
    passphrase_buf: String,
    active_input: ActiveInput,
    error: Option<String>,
    _browse_task: Option<Task<()>>,
}

impl Drop for SetupScreen {
    fn drop(&mut self) {
        self.passphrase_buf.zeroize();
    }
}

impl EventEmitter<SetupEvent> for SetupScreen {}

impl Focusable for SetupScreen {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SetupScreen {
    pub fn new(
        config: LocalAppConfig,
        schemes: Vec<ColorScheme>,
        ui_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let theme = Theme::compose(&config.ui_theme, &config.color_scheme, &schemes);
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let sync_path_buf = config.vault_dir.to_string_lossy().into_owned();
        let agent_status = detect_agent_status();

        Self {
            theme,
            ui_font_family,
            schemes,
            focus_handle,
            scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
            config,
            agent_status,
            sync_path_buf,
            passphrase_buf: String::new(),
            active_input: ActiveInput::Passphrase,
            error: None,
            _browse_task: None,
        }
    }

    fn target_vault_exists(&self) -> bool {
        let dir = expand_user_path(&self.sync_path_buf);
        VaultStore::open(dir).exists()
    }

    fn active_buffer_mut(&mut self) -> &mut String {
        match self.active_input {
            ActiveInput::SyncFolder => &mut self.sync_path_buf,
            ActiveInput::Passphrase => &mut self.passphrase_buf,
        }
    }

    fn apply_theme_selection(
        &mut self,
        ui_theme_id: String,
        color_scheme_id: String,
        cx: &mut Context<Self>,
    ) {
        self.config.ui_theme = ui_theme_id.clone();
        self.config.color_scheme = color_scheme_id.clone();
        self.theme = Theme::compose(&ui_theme_id, &color_scheme_id, &self.schemes);
        cx.emit(SetupEvent::ThemeChanged {
            ui_theme_id,
            color_scheme_id,
        });
        cx.notify();
    }

    fn browse_sync_folder(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select Vault Sync Folder".into()),
        });

        let task = cx.spawn(async move |weak, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await
                && let Some(chosen) = paths.into_iter().next()
            {
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.sync_path_buf = chosen.to_string_lossy().into_owned();
                            this.error = None;
                            cx.notify();
                        });
                    }
                });
            }
        });
        self._browse_task = Some(task);
    }

    fn submit_vault(&mut self, cx: &mut Context<Self>) {
        let expanded = expand_user_path(&self.sync_path_buf);
        if expanded.as_os_str().is_empty() {
            self.error = Some("Enter or browse for a vault folder".to_string());
            cx.notify();
            return;
        }

        let pass = Zeroizing::new(std::mem::take(&mut self.passphrase_buf));
        let remember = self.config.remember_in_keychain;

        let mut store = VaultStore::open(&expanded);
        let result = if store.exists() {
            store.unlock_with_passphrase(&pass, remember)
        } else {
            store.initialize(&pass, remember)
        };
        drop(pass);

        match result {
            Ok(()) => {
                self.config.vault_dir = expanded;
                self.config.onboarding_completed = true;
                let _ = self.config.save();
                self.error = None;
                cx.emit(SetupEvent::Complete {
                    config: Box::new(self.config.clone()),
                });
            }
            Err(err) => {
                self.error = Some(err.to_string());
                self.active_input = ActiveInput::Passphrase;
                cx.notify();
            }
        }
    }

    fn skip_setup(&mut self, cx: &mut Context<Self>) {
        self.passphrase_buf.zeroize();
        self.config.onboarding_completed = true;
        let _ = self.config.save();
        cx.emit(SetupEvent::Complete {
            config: Box::new(self.config.clone()),
        });
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        match key {
            "enter" => {
                self.submit_vault(cx);
                cx.stop_propagation();
                return;
            }
            "tab" => {
                self.active_input = match self.active_input {
                    ActiveInput::SyncFolder => ActiveInput::Passphrase,
                    ActiveInput::Passphrase => ActiveInput::SyncFolder,
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "backspace" => {
                let buf = self.active_buffer_mut();
                if mods.platform || mods.control {
                    buf.zeroize();
                } else {
                    buf.pop();
                }
                self.error = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        let is_paste = key == "v"
            && ((cfg!(target_os = "macos") && mods.platform)
                || (!cfg!(target_os = "macos") && mods.control));
        if is_paste {
            if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                let clean = text.replace(['\r', '\n'], "");
                self.active_buffer_mut().push_str(&clean);
                self.error = None;
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        if mods.platform || mods.control {
            return;
        }

        if let Some(ch) = event.keystroke.key_char.as_deref()
            && !ch.is_empty()
            && !ch.chars().all(|c| c.is_control())
        {
            self.active_buffer_mut().push_str(ch);
            self.error = None;
            cx.notify();
            cx.stop_propagation();
        }
    }

    fn render_input(
        &self,
        id: &'static str,
        value: &str,
        placeholder: &'static str,
        masked: bool,
        kind: ActiveInput,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let focused = self.active_input == kind;
        let empty = value.is_empty();
        let display: SharedString = if empty {
            placeholder.into()
        } else if masked {
            "•".repeat(value.chars().count()).into()
        } else {
            value.to_string().into()
        };

        div()
            .id(id)
            .relative()
            .flex()
            .items_center()
            .w_full()
            .h(px(34.0))
            .px(px(10.0))
            .rounded(px(7.0))
            .bg(theme.chrome_bg)
            .border_1()
            .border_color(if focused {
                theme.accent
            } else {
                theme.tab_border
            })
            .text_size(px(12.5))
            .overflow_hidden()
            .whitespace_nowrap()
            .cursor_text()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.active_input = kind;
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .when(focused && empty, |el| {
                el.child(
                    div()
                        .absolute()
                        .left(px(8.0))
                        .top(px(9.0))
                        .w(px(1.5))
                        .h(px(14.0))
                        .bg(theme.accent),
                )
            })
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_color(if empty {
                        theme.text_muted
                    } else {
                        theme.text_primary
                    })
                    .child(display),
            )
            .when(focused && !empty, |el| {
                el.child(div().flex_none().w(px(1.5)).h(px(14.0)).ml(px(1.0)).bg(theme.accent))
            })
            .into_any_element()
    }

    fn render_ui_theme_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme.clone();
        let mut rows = Vec::new();
        for (row_idx, chunk) in UI_THEMES.chunks(3).enumerate() {
            let mut cells = Vec::new();
            for (col_idx, ui) in chunk.iter().enumerate() {
                let idx = row_idx * 3 + col_idx;
                let ui_id = ui.id.to_string();
                let selected = self.config.ui_theme == ui.id;
                let t = theme.clone();
                let current_scheme = self.config.color_scheme.clone();
                let auto_scheme = if ui.id == "slate" {
                    "slate-dark".to_string()
                } else if ui.id == "minimal" || ui.id == "obsidian" {
                    "pitch-black".to_string()
                } else if ui.id == "paper"
                    && (current_scheme == "slate-dark"
                        || current_scheme == "fjord-dark"
                        || current_scheme == "pitch-black")
                {
                    "paper-light".to_string()
                } else if ui.id != "paper" && current_scheme == "paper-light" {
                    "slate-dark".to_string()
                } else if ui.id == "noctis" {
                    "noctis".to_string()
                } else {
                    current_scheme
                };

                cells.push(
                    div()
                        .id(("setup-ui", idx))
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .h(px(32.0))
                        .px(px(10.0))
                        .rounded(px(6.0))
                        .bg(if selected {
                            t.button_hover_bg
                        } else {
                            t.chrome_bg
                        })
                        .border_1()
                        .border_color(if selected { t.accent } else { t.tab_border })
                        .cursor_pointer()
                        .hover(|h| h.bg(t.tab_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.apply_theme_selection(ui_id.clone(), auto_scheme.clone(), cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(if selected {
                                    t.text_primary
                                } else {
                                    t.text_secondary
                                })
                                .child(ui.name),
                        )
                        .child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .gap(px(3.0))
                                .child(
                                    div()
                                        .w(px(9.0))
                                        .h(px(9.0))
                                        .rounded(px(2.5))
                                        .bg(rgb(ui.preview_chrome))
                                        .border_1()
                                        .border_color(t.tab_border),
                                )
                                .child(
                                    div()
                                        .w(px(9.0))
                                        .h(px(9.0))
                                        .rounded(px(2.5))
                                        .bg(rgb(ui.preview_accent)),
                                ),
                        ),
                );
            }
            let mut pad = 0usize;
            while cells.len() < 3 {
                cells.push(
                    div()
                        .id(("setup-ui-pad", row_idx * 3 + pad))
                        .flex_1()
                        .min_w_0(),
                );
                pad += 1;
            }
            rows.push(
                div()
                    .flex()
                    .w_full()
                    .gap(px(6.0))
                    .children(cells)
                    .into_any_element(),
            );
        }
        rows
    }

    fn render_color_scheme_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme.clone();
        let preview_schemes: Vec<_> = self.schemes.iter().take(6).collect();
        let mut rows = Vec::new();
        for (row_idx, chunk) in preview_schemes.chunks(3).enumerate() {
            let mut cells = Vec::new();
            for (col_idx, scheme) in chunk.iter().enumerate() {
                let idx = row_idx * 3 + col_idx;
                let scheme_id = scheme.id.clone();
                let ui_id = self.config.ui_theme.clone();
                let selected = self.config.color_scheme == scheme.id;
                let t = theme.clone();
                let p = &scheme.palette;

                cells.push(
                    div()
                        .id(("setup-scheme", idx))
                        .flex_1()
                        .min_w_0()
                        .p(px(7.0))
                        .rounded(px(6.0))
                        .bg(if selected {
                            t.button_hover_bg
                        } else {
                            t.chrome_bg
                        })
                        .border_1()
                        .border_color(if selected { t.accent } else { t.tab_border })
                        .cursor_pointer()
                        .hover(|h| h.bg(t.tab_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.apply_theme_selection(ui_id.clone(), scheme_id.clone(), cx);
                                cx.stop_propagation();
                            }),
                        )
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .h(px(18.0))
                                .px(px(6.0))
                                .rounded(px(4.0))
                                .bg(rgb(p.background.to_hex()))
                                .border_1()
                                .border_color(t.chrome_border)
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(9.5))
                                        .text_color(rgb(p.foreground.to_hex()))
                                        .child("$_"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(2.5))
                                        .child(swatch_dot(p.ansi[1].to_hex()))
                                        .child(swatch_dot(p.ansi[2].to_hex()))
                                        .child(swatch_dot(p.ansi[4].to_hex()))
                                        .child(swatch_dot(p.ansi[5].to_hex())),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(if selected {
                                    t.text_primary
                                } else {
                                    t.text_secondary
                                })
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(scheme.name.clone()),
                        ),
                );
            }
            let mut pad = 0usize;
            while cells.len() < 3 {
                cells.push(
                    div()
                        .id(("setup-scheme-pad", row_idx * 3 + pad))
                        .flex_1()
                        .min_w_0(),
                );
                pad += 1;
            }
            rows.push(
                div()
                    .flex()
                    .w_full()
                    .gap(px(6.0))
                    .children(cells)
                    .into_any_element(),
            );
        }
        rows
    }
}

fn swatch_dot(hex: u32) -> impl IntoElement {
    div().w(px(6.0)).h(px(6.0)).rounded_full().bg(rgb(hex))
}

impl Render for SetupScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let exists = self.target_vault_exists();
        let remember = self.config.remember_in_keychain;
        let keychain_label = if cfg!(target_os = "macos") {
            "Remember unlock key in macOS Keychain"
        } else if cfg!(target_os = "windows") {
            "Remember unlock key in Windows Credential Manager"
        } else {
            "Remember unlock key in OS Keyring"
        };
        let agent_dot = if self.agent_status.available {
            theme.status_active
        } else {
            rgb(0xe5c07b).into()
        };

        let sync_input = self.render_input(
            "setup-sync-input",
            &self.sync_path_buf,
            "~/Dropbox/Fjord",
            false,
            ActiveInput::SyncFolder,
            cx,
        );
        let pass_input = self.render_input(
            "setup-pass-input",
            &self.passphrase_buf,
            if exists {
                "Enter existing vault master passphrase"
            } else {
                "Choose a master passphrase (min 8 chars)"
            },
            true,
            ActiveInput::Passphrase,
            cx,
        );
        let ui_rows = self.render_ui_theme_rows(cx);
        let scheme_rows = self.render_color_scheme_rows(cx);

        let p = &theme.terminal_palette;
        let setup_preview = div()
            .w_full()
            .rounded(px(9.0))
            .overflow_hidden()
            .border_1()
            .border_color(theme.modal_border())
            .flex()
            .flex_col()
            .child(
                div()
                    .w_full()
                    .h(px(30.0))
                    .px(px(10.0))
                    .bg(theme.chrome_bg)
                    .border_b_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_end()
                    .gap(px(6.0))
                    .child(
                        div()
                            .relative()
                            .h(px(24.0))
                            .px(px(10.0))
                            .bg(theme.tab_active_bg)
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(theme.status_active),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_primary)
                                    .child("fjord — local shell"),
                            )
                            .child(
                                div()
                                    .absolute()
                                    .bottom(px(0.0))
                                    .left(px(0.0))
                                    .right(px(0.0))
                                    .h(px(2.0))
                                    .bg(theme.accent),
                            ),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .px(px(14.0))
                    .py(px(11.0))
                    .bg(rgb(p.background.to_hex()))
                    .text_size(px(12.0))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(div().text_color(rgb(p.ansi[2].to_hex())).child("➜"))
                            .child(div().text_color(rgb(p.ansi[6].to_hex())).child("~/projects"))
                            .child(
                                div()
                                    .text_color(rgb(p.ansi[4].to_hex()))
                                    .child("git:(main)"),
                            )
                            .child(
                                div()
                                    .text_color(rgb(p.foreground.to_hex()))
                                    .child("ssh prod-01"),
                            )
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(14.0))
                                    .bg(rgb(p.cursor.to_hex())),
                            ),
                    ),
            );

        div()
            .id("setup-screen")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .bg(theme.modal_bg())
            .font_family(self.ui_font_family.clone())
            .flex()
            .flex_col()
            // Distinct full-width Header bar clearly separated from content
            .child(
                div()
                    .flex_none()
                    .px(px(28.0))
                    .py(px(16.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_b_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.0))
                    .w_full()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(18.0))
                                    .text_color(theme.text_primary)
                                    .child("Welcome to Fjord"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(
                                        "Native GPU terminal & SSH client with encrypted local-first sync.",
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(999.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .whitespace_nowrap()
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(agent_dot),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_secondary)
                                    .child(self.agent_status.label.clone()),
                            ),
                    ),
            )
            // Full-height scrollable onboarding body
            .child(
                div()
                    .id("setup-scroll-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll_handle)
                    .px(px(28.0))
                    .py(px(24.0))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .w_full()
                            .max_w(px(880.0))
                            .flex()
                            .flex_col()
                            .gap(px(20.0))
                            .child(setup_preview)
                            // Window Theme section
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_baseline()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(theme.text_primary)
                                                    .child("Window Theme"),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child("Chrome, tab bar & layout"),
                                            ),
                                    )
                                    .children(ui_rows),
                            )
                            // Terminal Color Scheme section
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_baseline()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(theme.text_primary)
                                                    .child("Terminal Color Scheme"),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child("Terminal background & ANSI colors (more in Settings)"),
                                            ),
                                    )
                                    .children(scheme_rows),
                            )
                            // Encrypted Vault setup
                            .child(
                                div()
                                    .p(px(16.0))
                                    .rounded(px(9.0))
                                    .bg(theme.modal_card_bg())
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .flex()
                                    .flex_col()
                                    .gap(px(12.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .child(
                                                div()
                                                    .text_size(px(13.5))
                                                    .text_color(theme.text_primary)
                                                    .child(if exists {
                                                        "Unlock Existing Encrypted Vault"
                                                    } else {
                                                        "Set Up Encrypted Sync Vault"
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_muted)
                                                    .child(
                                                        "Encrypted with Argon2id + XChaCha20-Poly1305 (one file per object for conflict-free Dropbox, iCloud, or OneDrive sync).",
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_secondary)
                                                    .child("Vault Sync Folder"),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .w_full()
                                                    .child(div().flex_1().min_w_0().child(sync_input))
                                                    .child(
                                                        div()
                                                            .id("setup-browse-folder-btn")
                                                            .flex_none()
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .h(px(34.0))
                                                            .px(px(12.0))
                                                            .rounded(px(7.0))
                                                            .bg(theme.chrome_bg)
                                                            .border_1()
                                                            .border_color(theme.modal_border())
                                                            .text_size(px(12.0))
                                                            .text_color(theme.text_secondary)
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.browse_sync_folder(cx);
                                                                    cx.stop_propagation();
                                                                }),
                                                            )
                                                            .child("Browse…"),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_secondary)
                                                    .child("Master Passphrase"),
                                            )
                                            .child(pass_input),
                                    )
                                    .child(
                                        div()
                                            .id("setup-remember-toggle")
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.config.remember_in_keychain =
                                                        !this.config.remember_in_keychain;
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .w(px(14.0))
                                                    .h(px(14.0))
                                                    .rounded(px(3.5))
                                                    .border_1()
                                                    .border_color(if remember {
                                                        theme.accent
                                                    } else {
                                                        theme.tab_border
                                                    })
                                                    .bg(if remember {
                                                        theme.accent
                                                    } else {
                                                        theme.chrome_bg
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .text_size(px(10.0))
                                                    .text_color(theme.accent_fg)
                                                    .when(remember, |el| el.child("✓")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.0))
                                                    .text_color(theme.text_secondary)
                                                    .child(keychain_label),
                                            ),
                                    )
                                    .when_some(self.error.clone(), |el, err| {
                                        el.child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(rgb(0xe06c75))
                                                .child(err),
                                        )
                                    }),
                            ),
                    ),
            )
            // Distinct full-width Footer bar
            .child(
                div()
                    .flex_none()
                    .px(px(28.0))
                    .py(px(12.0))
                    .bg(theme.modal_sidebar_bg())
                    .border_t_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .id("setup-skip-btn")
                            .px(px(12.0))
                            .py(px(7.0))
                            .rounded(px(6.0))
                            .text_size(px(12.0))
                            .text_color(theme.text_muted)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.skip_setup(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Skip for now (local terminal only)"),
                    )
                    .child(
                        div()
                            .id("setup-submit-btn")
                            .px(px(18.0))
                            .py(px(8.0))
                            .rounded(px(7.0))
                            .bg(theme.accent)
                            .text_size(px(12.5))
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .hover(|h| h.opacity(0.9))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.submit_vault(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if exists {
                                "Unlock Vault & Launch"
                            } else {
                                "Create Vault & Launch"
                            }),
                    ),
            )
    }
}
