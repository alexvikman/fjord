//! Keyboard-first Quick Connect SSH modal overlay.

use fjord_ssh::agent::{AgentStatus, detect_agent_status};
use fjord_ssh::ssh::{SshAuth, SshConfig};
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

/// Events emitted by the Quick Connect modal.
#[derive(Debug, Clone)]
pub enum QuickConnectEvent {
    Connect {
        config: Box<SshConfig>,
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
    target: TextFieldState,
    password: TextFieldState,
    can_save: bool,
    save_connection: bool,
    save_name: TextFieldState,
    active_field: ActiveField,
    target_badge: Option<&'static str>,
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
        target_badge: Option<&'static str>,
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
            target: TextFieldState::new(),
            password: TextFieldState::new(),
            can_save,
            save_connection: false,
            save_name: TextFieldState::new(),
            active_field: ActiveField::Target,
            target_badge,
            agent_status,
            error: None,
        }
    }

    fn active_field_state(&self) -> (&TextFieldState, bool) {
        match self.active_field {
            ActiveField::Target => (&self.target, false),
            ActiveField::Password => (&self.password, true),
            ActiveField::SaveName => (&self.save_name, false),
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        match SshConfig::parse_target(&self.target.text()) {
            Ok(mut config) => {
                if !self.password.is_empty() {
                    let pwd = self.password.take_text();
                    config.auth = SshAuth::agent_or_password(pwd);
                } else {
                    config.auth = SshAuth::Agent;
                }
                let save_as = if self.can_save && self.save_connection {
                    let raw = self.save_name.text();
                    let trimmed = raw.trim();
                    Some(if trimmed.is_empty() {
                        config.host.clone()
                    } else {
                        trimmed.to_string()
                    })
                } else {
                    None
                };
                self.error = None;
                cx.emit(QuickConnectEvent::Connect {
                    config: Box::new(config),
                    save_as,
                });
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
                let has_save_name = self.can_save && self.save_connection;
                self.active_field = if mods.shift {
                    match self.active_field {
                        ActiveField::Target if has_save_name => ActiveField::SaveName,
                        ActiveField::Target => ActiveField::Password,
                        ActiveField::Password => ActiveField::Target,
                        ActiveField::SaveName => ActiveField::Password,
                    }
                } else {
                    match self.active_field {
                        ActiveField::Target => ActiveField::Password,
                        ActiveField::Password if has_save_name => ActiveField::SaveName,
                        ActiveField::Password | ActiveField::SaveName => ActiveField::Target,
                    }
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        // Ctrl+U clears the active field (ignoring AltGr combinations).
        if mods.control && !mods.alt && !mods.platform && key == "u" {
            self.active_field_state().0.zeroize();
            self.error = None;
            cx.notify();
            cx.stop_propagation();
            return;
        }

        let (field, masked) = self.active_field_state();
        let field = field.clone();
        let outcome = field.handle_key_down(event, masked, cx);
        if outcome.handled {
            if outcome.text_changed {
                self.error = None;
            }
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
        let save_checked = self.save_connection;
        let weak_target = cx.entity().downgrade();
        let weak_pwd = cx.entity().downgrade();
        let weak_save = cx.entity().downgrade();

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
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(14.5))
                                            .text_color(theme.text_primary)
                                            .child("Quick Connect (SSH)"),
                                    )
                                    .when_some(self.target_badge, |row, badge| {
                                        row.child(
                                            div()
                                                .px(px(6.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(theme.accent.opacity(0.16))
                                                .border_1()
                                                .border_color(theme.accent.opacity(0.45))
                                                .text_size(px(10.5))
                                                .text_color(theme.accent)
                                                .child(badge),
                                        )
                                    }),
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
                            .child(render_text_field(
                                "ssh-target-input",
                                &self.target,
                                "user@hostname[:port]",
                                target_focused,
                                TextFieldStyle {
                                    font_family: self.ui_font_family.clone(),
                                    font_size: px(13.0),
                                    height: px(34.0),
                                    padding_x: px(10.0),
                                    radius: px(6.0),
                                    bg: theme.chrome_bg,
                                    border: theme.tab_border,
                                    focused_border: theme.accent,
                                    text_color: theme.text_primary,
                                    placeholder_color: theme.text_muted,
                                    caret_color: theme.accent,
                                    selection_bg: theme.accent.opacity(0.32),
                                    masked: false,
                                },
                                move |window, cx| {
                                    if let Some(entity) = weak_target.upgrade() {
                                        entity.update(cx, |this, cx| {
                                            this.active_field = ActiveField::Target;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            )),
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
                            .child(render_text_field(
                                "ssh-password-input",
                                &self.password,
                                "Optional — leave blank for SSH Agent",
                                password_focused,
                                TextFieldStyle {
                                    font_family: self.ui_font_family.clone(),
                                    font_size: px(13.0),
                                    height: px(34.0),
                                    padding_x: px(10.0),
                                    radius: px(6.0),
                                    bg: theme.chrome_bg,
                                    border: theme.tab_border,
                                    focused_border: theme.accent,
                                    text_color: theme.text_primary,
                                    placeholder_color: theme.text_muted,
                                    caret_color: theme.accent,
                                    selection_bg: theme.accent.opacity(0.32),
                                    masked: true,
                                },
                                move |window, cx| {
                                    if let Some(entity) = weak_pwd.upgrade() {
                                        entity.update(cx, |this, cx| {
                                            this.active_field = ActiveField::Password;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            )),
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
                                    inner.child(render_text_field(
                                        "ssh-save-name-input",
                                        &self.save_name,
                                        "Connection name (optional — defaults to hostname)",
                                        save_name_focused,
                                        TextFieldStyle {
                                            font_family: self.ui_font_family.clone(),
                                            font_size: px(12.5),
                                            height: px(32.0),
                                            padding_x: px(10.0),
                                            radius: px(6.0),
                                            bg: theme.chrome_bg,
                                            border: theme.tab_border,
                                            focused_border: theme.accent,
                                            text_color: theme.text_primary,
                                            placeholder_color: theme.text_muted,
                                            caret_color: theme.accent,
                                            selection_bg: theme.accent.opacity(0.32),
                                            masked: false,
                                        },
                                        move |window, cx| {
                                            if let Some(entity) = weak_save.upgrade() {
                                                entity.update(cx, |this, cx| {
                                                    this.active_field = ActiveField::SaveName;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                });
                                            }
                                        },
                                    ))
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
                                                cx.listener(|this, _, _, cx| {
                                                    this.password.zeroize();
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
