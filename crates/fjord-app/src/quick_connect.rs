//! Keyboard-first Quick Connect SSH modal overlay.

use fjord_ssh::agent::{AgentStatus, detect_agent_status};
use fjord_ssh::ssh::{SshAuth, SshConfig};
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};
use zeroize::Zeroize;

use crate::theme::Theme;

/// Events emitted by the Quick Connect modal.
#[derive(Debug, Clone)]
pub enum QuickConnectEvent {
    Connect {
        config: SshConfig,
        save_as: Option<String>,
    },
    OpenConnectionManager,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    Target,
    Password,
    SaveName,
}

/// Modal dialog for opening a native SSH connection (1Password agent or password).
pub struct QuickConnectModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    target: String,
    password: String,
    can_save: bool,
    save_connection: bool,
    save_name: String,
    active_field: ActiveField,
    agent_status: AgentStatus,
    error: Option<String>,
}

impl EventEmitter<QuickConnectEvent> for QuickConnectModal {}

impl Focusable for QuickConnectModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for QuickConnectModal {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl QuickConnectModal {
    pub fn new(
        can_save: bool,
        theme: Theme,
        ui_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let agent_status = detect_agent_status();

        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            target: String::new(),
            password: String::new(),
            can_save,
            save_connection: false,
            save_name: String::new(),
            active_field: ActiveField::Target,
            agent_status,
            error: None,
        }
    }

    fn active_buffer_mut(&mut self) -> &mut String {
        match self.active_field {
            ActiveField::Target => &mut self.target,
            ActiveField::Password => &mut self.password,
            ActiveField::SaveName => &mut self.save_name,
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        match SshConfig::parse_target(&self.target) {
            Ok(mut config) => {
                if !self.password.is_empty() {
                    let pwd = std::mem::take(&mut self.password);
                    config.auth = SshAuth::agent_or_password(pwd);
                } else {
                    config.auth = SshAuth::Agent;
                }
                let save_as = if self.can_save && self.save_connection {
                    let trimmed = self.save_name.trim();
                    Some(if trimmed.is_empty() {
                        config.host.clone()
                    } else {
                        trimmed.to_string()
                    })
                } else {
                    None
                };
                self.error = None;
                cx.emit(QuickConnectEvent::Connect { config, save_as });
            }
            Err(msg) => {
                self.error = Some(msg);
                self.active_field = ActiveField::Target;
                cx.notify();
            }
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        match key {
            "escape" => {
                self.password.zeroize();
                cx.emit(QuickConnectEvent::Cancel);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                self.submit(cx);
                cx.stop_propagation();
                return;
            }
            "tab" => {
                self.active_field = match self.active_field {
                    ActiveField::Target => ActiveField::Password,
                    ActiveField::Password if self.can_save && self.save_connection => {
                        ActiveField::SaveName
                    }
                    ActiveField::Password | ActiveField::SaveName => ActiveField::Target,
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "backspace" => {
                if mods.platform || mods.control {
                    self.active_buffer_mut().zeroize();
                } else {
                    self.active_buffer_mut().pop();
                }
                self.error = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        // Handle paste (Cmd+V on macOS, Ctrl+V on Windows/Linux).
        let is_paste = key == "v"
            && ((cfg!(target_os = "macos") && mods.platform)
                || (!cfg!(target_os = "macos") && mods.control));
        if is_paste {
            if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                let single_line = text.replace(['\r', '\n'], "");
                self.active_buffer_mut().push_str(&single_line);
                self.error = None;
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        // Ctrl+U clears the active field.
        if mods.control && key == "u" {
            self.active_buffer_mut().zeroize();
            self.error = None;
            cx.notify();
            cx.stop_propagation();
            return;
        }

        // Ignore other platform/control shortcuts.
        if mods.platform || mods.control {
            return;
        }

        if let Some(ch) = event.keystroke.key_char.as_deref() {
            if !ch.is_empty() && !ch.chars().all(|c| c.is_control()) {
                self.active_buffer_mut().push_str(ch);
                self.error = None;
                cx.notify();
                cx.stop_propagation();
            }
        } else if !mods.alt && key.len() == 1 {
            let ch = if mods.shift {
                key.to_ascii_uppercase()
            } else {
                key.to_string()
            };
            self.active_buffer_mut().push_str(&ch);
            self.error = None;
            cx.notify();
            cx.stop_propagation();
        }
    }
}

impl Render for QuickConnectModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let target_focused = self.active_field == ActiveField::Target;
        let password_focused = self.active_field == ActiveField::Password;
        let save_name_focused = self.active_field == ActiveField::SaveName;

        let target_empty = self.target.is_empty();
        let password_empty = self.password.is_empty();
        let save_name_empty = self.save_name.is_empty();
        let target_text: SharedString = self.target.clone().into();
        let password_text: SharedString = "•".repeat(self.password.chars().count()).into();
        let save_name_text: SharedString = self.save_name.clone().into();
        let save_checked = self.save_connection;

        let agent_dot = if self.agent_status.available {
            theme.status_active
        } else {
            gpui::rgb(0xe5c07b).into()
        };

        div()
            .id("quick-connect-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(rgba(0x090b10b8))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(92.0))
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
                    .id("quick-connect-card")
                    .occlude()
                    .w(px(450.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .p(px(18.0))
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.focus_handle.focus(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    // Header
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .text_color(theme.text_primary)
                                    .child("Quick Connect (SSH)"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.0))
                                    .child(
                                        div()
                                            .id("quick-connect-open-mgr")
                                            .text_size(px(11.5))
                                            .text_color(theme.accent)
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.password.zeroize();
                                                    cx.emit(
                                                        QuickConnectEvent::OpenConnectionManager,
                                                    );
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Saved Connections →"),
                                    )
                                    .child(
                                        div()
                                            .id("quick-connect-close-btn")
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
                                                cx.listener(|this, _, _, cx| {
                                                    this.password.zeroize();
                                                    cx.emit(QuickConnectEvent::Cancel);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("×"),
                                    ),
                            ),
                    )
                    // SSH Agent status pill
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(7.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(theme.chrome_border)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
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
                                            .text_size(px(12.0))
                                            .text_color(theme.text_primary)
                                            .child(self.agent_status.label.clone()),
                                    ),
                            )
                            .when_some(self.agent_status.detail.clone(), |el, detail| {
                                el.child(
                                    div()
                                        .pl(px(15.0))
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(detail),
                                )
                            }),
                    )
                    // Target input
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Host"),
                            )
                            .child(
                                div()
                                    .id("ssh-target-input")
                                    .relative()
                                    .flex()
                                    .items_center()
                                    .h(px(34.0))
                                    .px(px(10.0))
                                    .rounded(px(6.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(if target_focused {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(13.0))
                                    .cursor_text()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, window, cx| {
                                            this.active_field = ActiveField::Target;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .when(target_focused && target_empty, |el| {
                                        el.child(
                                            div()
                                                .absolute()
                                                .left(px(8.0))
                                                .top(px(8.5))
                                                .w(px(1.5))
                                                .h(px(15.0))
                                                .bg(theme.accent),
                                        )
                                    })
                                    .when(target_empty, |el| {
                                        el.child(
                                            div()
                                                .text_color(theme.text_muted)
                                                .child("user@hostname[:port]"),
                                        )
                                    })
                                    .when(!target_empty, |el| {
                                        el.child(
                                            div()
                                                .text_color(theme.text_primary)
                                                .child(target_text),
                                        )
                                    })
                                    .when(target_focused && !target_empty, |el| {
                                        el.child(
                                            div()
                                                .w(px(1.5))
                                                .h(px(15.0))
                                                .ml(px(1.0))
                                                .bg(theme.accent),
                                        )
                                    }),
                            ),
                    )
                    // Optional password input
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Password"),
                            )
                            .child(
                                div()
                                    .id("ssh-password-input")
                                    .relative()
                                    .flex()
                                    .items_center()
                                    .h(px(34.0))
                                    .px(px(10.0))
                                    .rounded(px(6.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(if password_focused {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(13.0))
                                    .cursor_text()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, window, cx| {
                                            this.active_field = ActiveField::Password;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .when(password_focused && password_empty, |el| {
                                        el.child(
                                            div()
                                                .absolute()
                                                .left(px(8.0))
                                                .top(px(8.5))
                                                .w(px(1.5))
                                                .h(px(15.0))
                                                .bg(theme.accent),
                                        )
                                    })
                                    .when(password_empty, |el| {
                                        el.child(
                                            div()
                                                .text_color(theme.text_muted)
                                                .child("Optional — leave blank for SSH Agent"),
                                        )
                                    })
                                    .when(!password_empty, |el| {
                                        el.child(
                                            div()
                                                .text_color(theme.text_primary)
                                                .child(password_text),
                                        )
                                    })
                                    .when(password_focused && !password_empty, |el| {
                                        el.child(
                                            div()
                                                .w(px(1.5))
                                                .h(px(15.0))
                                                .ml(px(1.0))
                                                .bg(theme.accent),
                                        )
                                    }),
                            ),
                    )
                    // Optional: save this host to the encrypted Connection Manager
                    .when(self.can_save, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .id("ssh-save-toggle")
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.save_connection = !this.save_connection;
                                                if this.save_connection {
                                                    this.active_field = ActiveField::SaveName;
                                                } else if this.active_field == ActiveField::SaveName
                                                {
                                                    this.active_field = ActiveField::Target;
                                                }
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .w(px(14.0))
                                                .h(px(14.0))
                                                .rounded(px(3.0))
                                                .border_1()
                                                .border_color(if save_checked {
                                                    theme.accent
                                                } else {
                                                    theme.tab_border
                                                })
                                                .bg(if save_checked {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(10.0))
                                                .text_color(gpui::rgb(0x0f1218))
                                                .child(if save_checked { "✓" } else { "" }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_secondary)
                                                .child("Save to Connection Manager"),
                                        ),
                                )
                                .when(save_checked, |inner| {
                                    inner.child(
                                        div()
                                            .id("ssh-save-name-input")
                                            .relative()
                                            .flex()
                                            .items_center()
                                            .h(px(32.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(if save_name_focused {
                                                theme.accent
                                            } else {
                                                theme.tab_border
                                            })
                                            .text_size(px(12.5))
                                            .cursor_text()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, window, cx| {
                                                    this.active_field = ActiveField::SaveName;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .when(save_name_focused && save_name_empty, |f| {
                                                f.child(
                                                    div()
                                                        .absolute()
                                                        .left(px(8.0))
                                                        .top(px(8.0))
                                                        .w(px(1.5))
                                                        .h(px(14.0))
                                                        .bg(theme.accent),
                                                )
                                            })
                                            .when(save_name_empty, |f| {
                                                f.child(
                                                    div()
                                                        .text_color(theme.text_muted)
                                                        .child("Connection name (optional — defaults to hostname)"),
                                                )
                                            })
                                            .when(!save_name_empty, |f| {
                                                f.child(
                                                    div()
                                                        .text_color(theme.text_primary)
                                                        .child(save_name_text),
                                                )
                                            })
                                            .when(save_name_focused && !save_name_empty, |f| {
                                                f.child(
                                                    div()
                                                        .w(px(1.5))
                                                        .h(px(14.0))
                                                        .ml(px(1.0))
                                                        .bg(theme.accent),
                                                )
                                            }),
                                    )
                                }),
                        )
                    })
                    // Validation error
                    .when_some(self.error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(11.5))
                                .text_color(gpui::rgb(0xe06c75))
                                .child(err),
                        )
                    })
                    // Footer actions
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .pt(px(4.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("Tab to switch · Enter to connect"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("ssh-cancel-btn")
                                            .px(px(12.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(theme.tab_border)
                                            .text_size(px(12.0))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(QuickConnectEvent::Cancel);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Cancel"),
                                    )
                                    .child(
                                        div()
                                            .id("ssh-connect-btn")
                                            .px(px(14.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(theme.accent)
                                            .text_size(px(12.0))
                                            .text_color(gpui::rgb(0x0f1218))
                                            .cursor_pointer()
                                            .hover(|h| h.opacity(0.9))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.submit(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Connect"),
                                    ),
                            ),
                    ),
            )
    }
}
