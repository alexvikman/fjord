//! Interactive SSH MFA / PAM (`keyboard-interactive`, RFC 4256) challenge modal.

use fjord_ssh::ssh::KeyboardInteractivePrompt;
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};
use zeroize::Zeroizing;

use crate::theme::Theme;

/// Emitted when the user submits or cancels an SSH `keyboard-interactive` prompt.
#[derive(Debug, Clone, Copy)]
pub enum MfaModalEvent {
    Closed,
}

/// Modal dialog for answering RFC 4256 SSH `keyboard-interactive` (TOTP / 2FA / PAM) challenges.
pub struct MfaModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    prompt: Option<KeyboardInteractivePrompt>,
    answers: Vec<Zeroizing<String>>,
    active_field: usize,
}

impl EventEmitter<MfaModalEvent> for MfaModal {}

impl Focusable for MfaModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl MfaModal {
    pub fn new(
        theme: Theme,
        ui_font_family: SharedString,
        prompt: KeyboardInteractivePrompt,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let answers = (0..prompt.fields.len())
            .map(|_| Zeroizing::new(String::new()))
            .collect();
        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            prompt: Some(prompt),
            answers,
            active_field: 0,
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if let Some(prompt) = self.prompt.take() {
            let plain: Vec<String> = self.answers.iter().map(|z| z.to_string()).collect();
            self.answers.clear();
            prompt.respond(Some(plain));
        }
        cx.emit(MfaModalEvent::Closed);
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        self.answers.clear();
        if let Some(prompt) = self.prompt.take() {
            prompt.respond(None);
        }
        cx.emit(MfaModalEvent::Closed);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;

        match key {
            "escape" => {
                self.cancel(cx);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                if self.active_field + 1 < self.answers.len() {
                    self.active_field += 1;
                    cx.notify();
                } else {
                    self.submit(cx);
                }
                cx.stop_propagation();
                return;
            }
            "tab" => {
                if !self.answers.is_empty() {
                    if mods.shift {
                        self.active_field =
                            (self.active_field + self.answers.len() - 1) % self.answers.len();
                    } else {
                        self.active_field = (self.active_field + 1) % self.answers.len();
                    }
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            "backspace" => {
                if let Some(buf) = self.answers.get_mut(self.active_field) {
                    buf.pop();
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            "v" if mods.platform || (cfg!(not(target_os = "macos")) && mods.control) => {
                if let Some(item) = cx.read_from_clipboard()
                    && let Some(text) = item.text()
                    && let Some(buf) = self.answers.get_mut(self.active_field)
                {
                    let clean: String = text
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(256)
                        .collect();
                    buf.push_str(&clean);
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if !mods.control
            && !mods.platform
            && !mods.alt
            && let Some(ch) = &event.keystroke.key_char
            && !ch.is_empty()
            && !ch.chars().any(|c| c.is_control())
            && let Some(buf) = self.answers.get_mut(self.active_field)
            && buf.len() < 256
        {
            buf.push_str(ch);
            cx.notify();
            cx.stop_propagation();
        }
    }
}

impl Drop for MfaModal {
    fn drop(&mut self) {
        self.answers.clear();
        if let Some(prompt) = self.prompt.take() {
            prompt.respond(None);
        }
    }
}

impl Render for MfaModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let (target, server_name, instructions, fields) = match &self.prompt {
            Some(p) => {
                let host_str = if p.port == 22 {
                    format!("{}@{}", p.username, p.host)
                } else {
                    format!("{}@{}:{}", p.username, p.host, p.port)
                };
                let server_name: String = p.name.trim().chars().take(128).collect();
                let instructions: String = p.instructions.trim().chars().take(1024).collect();
                (host_str, server_name, instructions, p.fields.clone())
            }
            None => (String::new(), String::new(), String::new(), Vec::new()),
        };

        let mut field_els = Vec::with_capacity(fields.len());
        for (idx, field) in fields.iter().enumerate() {
            let is_active = idx == self.active_field;
            let raw_val = self
                .answers
                .get(idx)
                .map(|z| z.as_str())
                .unwrap_or_default();
            let display_val = if field.echo {
                raw_val.to_string()
            } else {
                "•".repeat(raw_val.chars().count())
            };
            let label = if field.prompt.trim().is_empty() {
                "Verification code".to_string()
            } else {
                field.prompt.trim().chars().take(160).collect()
            };

            field_els.push(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child(label),
                    )
                    .child(
                        div()
                            .id(("mfa-field", idx))
                            .relative()
                            .flex()
                            .items_center()
                            .h(px(32.0))
                            .px(px(10.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(if is_active {
                                theme.accent
                            } else {
                                theme.chrome_border
                            })
                            .text_size(px(13.0))
                            .text_color(if display_val.is_empty() {
                                theme.text_muted
                            } else {
                                theme.text_primary
                            })
                            .cursor_text()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.active_field = idx;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .when(is_active && display_val.is_empty(), |el| {
                                el.child(
                                    div()
                                        .absolute()
                                        .left(px(8.0))
                                        .top(px(8.0))
                                        .w(px(1.5))
                                        .h(px(14.0))
                                        .bg(theme.accent),
                                )
                            })
                            .when(!display_val.is_empty(), |el| {
                                el.child(div().child(display_val)).when(is_active, |row| {
                                    row.child(
                                        div()
                                            .flex_none()
                                            .w(px(1.5))
                                            .h(px(14.0))
                                            .ml(px(1.0))
                                            .bg(theme.accent),
                                    )
                                })
                            }),
                    ),
            );
        }

        div()
            .id("mfa-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(rgba(0x090b10c8))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(96.0))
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
                    .id("mfa-card")
                    .w(px(440.0))
                    .rounded(px(10.0))
                    .bg(theme.tab_active_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .shadow_lg()
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|_, _, _, cx| {
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(16.0))
                            .py(px(12.0))
                            .bg(theme.chrome_bg)
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .text_color(theme.text_primary)
                                            .child("SSH Server Challenge"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(target),
                                    ),
                            )
                            .child(
                                div()
                                    .id("mfa-close-btn")
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(14.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.cancel(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    )
                    .child(
                        div()
                            .id("mfa-body")
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                            .p(px(16.0))
                            .max_h(px(440.0))
                            .overflow_y_scroll()
                            .when(!server_name.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(format!("Server prompt: {server_name}")),
                                )
                            })
                            .when(!instructions.trim().is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(instructions.trim().to_string()),
                                )
                            })
                            .children(field_els),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .px(px(16.0))
                            .py(px(10.0))
                            .bg(theme.chrome_bg)
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .child(
                                div()
                                    .id("mfa-cancel-btn")
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(theme.chrome_border)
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
                                            this.cancel(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("mfa-submit-btn")
                                    .px(px(14.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .text_size(px(12.0))
                                    .text_color(gpui::rgb(0x0f1218))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.submit(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Authenticate"),
                            ),
                    ),
            )
    }
}
