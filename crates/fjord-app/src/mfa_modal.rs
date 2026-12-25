//! Interactive SSH MFA / PAM (`keyboard-interactive`, RFC 4256) challenge modal.

use fjord_ssh::ssh::KeyboardInteractivePrompt;
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Window, div, prelude::*, px, rgba,
};

use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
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
    answers: Vec<TextFieldState>,
    active_field: usize,
    save_password_label: Option<String>,
    save_password: bool,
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
        save_password_label: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let answers = (0..prompt.fields.len())
            .map(|_| TextFieldState::new())
            .collect();
        // Only allow saving a password to the local vault when the server did not attach custom
        // instructions or a challenge banner that could be used to phish a vault passphrase.
        let save_password_label = if prompt.is_password_prompt
            && prompt.name.trim().is_empty()
            && prompt.instructions.trim().is_empty()
        {
            save_password_label
        } else {
            None
        };
        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            prompt: Some(prompt),
            answers,
            active_field: 0,
            save_password_label,
            save_password: false,
        }
    }

    fn clear_answers(&mut self) {
        for field in &self.answers {
            field.zeroize();
        }
        self.answers.clear();
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if let Some(prompt) = self.prompt.take() {
            let plain: Vec<zeroize::Zeroizing<String>> = self
                .answers
                .iter()
                .map(|f| zeroize::Zeroizing::new(f.take_text()))
                .collect();
            let save = self.save_password && self.save_password_label.is_some();
            self.clear_answers();
            prompt.respond_with_save(Some(plain), save);
        }
        cx.emit(MfaModalEvent::Closed);
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        self.clear_answers();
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
            _ => {}
        }

        let masked = self
            .prompt
            .as_ref()
            .and_then(|p| p.fields.get(self.active_field))
            .map(|f| !f.echo)
            .unwrap_or(true);
        if let Some(field) = self.answers.get(self.active_field).cloned() {
            let outcome = field.handle_key_down(event, masked, cx);
            if outcome.handled {
                if outcome.text_changed {
                    field.truncate_chars(256);
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }
}

impl Drop for MfaModal {
    fn drop(&mut self) {
        self.clear_answers();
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
                let instructions: String = p
                    .instructions
                    .trim()
                    .lines()
                    .take(6)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .chars()
                    .take(512)
                    .collect();
                (host_str, server_name, instructions, p.fields.clone())
            }
            None => (String::new(), String::new(), String::new(), Vec::new()),
        };

        let mut field_els = Vec::with_capacity(fields.len());
        for (idx, field) in fields.iter().enumerate() {
            let is_active = idx == self.active_field;
            let Some(answer_state) = self.answers.get(idx) else {
                continue;
            };
            let label = if field.prompt.trim().is_empty() {
                "Verification code".to_string()
            } else {
                field.prompt.trim().chars().take(160).collect()
            };
            let weak = cx.entity().downgrade();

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
                    .child(render_text_field(
                        ("mfa-field", idx),
                        answer_state,
                        "",
                        is_active,
                        TextFieldStyle {
                            font_family: self.ui_font_family.clone(),
                            font_size: px(13.0),
                            height: px(32.0),
                            padding_x: px(10.0),
                            radius: px(6.0),
                            bg: theme.chrome_bg,
                            border: theme.chrome_border,
                            focused_border: theme.accent,
                            text_color: theme.text_primary,
                            placeholder_color: theme.text_muted,
                            caret_color: theme.accent,
                            selection_bg: theme.accent.opacity(0.32),
                            masked: !field.echo,
                        },
                        move |window, cx| {
                            if let Some(entity) = weak.upgrade() {
                                entity.update(cx, |this, cx| {
                                    this.active_field = idx;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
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
                        cx.listener(|this, _, window, cx| {
                            this.focus_handle.focus(window, cx);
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
                            .rounded_t(px(9.0))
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
                            .restrict_scroll_to_axis()
                            .when(!server_name.is_empty() || !instructions.trim().is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .px(px(10.0))
                                        .py(px(8.0))
                                        .rounded(px(6.0))
                                        .bg(theme.chrome_bg)
                                        .border_1()
                                        .border_color(theme.chrome_border)
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(theme.text_muted)
                                                .child("Remote server message (untrusted)"),
                                        )
                                        .when(!server_name.is_empty(), |box_el| {
                                            box_el.child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_secondary)
                                                    .child(server_name.clone()),
                                            )
                                        })
                                        .when(!instructions.trim().is_empty(), |box_el| {
                                            box_el.child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_muted)
                                                    .child(instructions.trim().to_string()),
                                            )
                                        }),
                                )
                            })
                            .children(field_els)
                            .when_some(self.save_password_label.clone(), |el, save_label| {
                                let checked = self.save_password;
                                el.child(
                                    div()
                                        .id("mfa-save-password-toggle")
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .pt(px(2.0))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.save_password = !this.save_password;
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .w(px(15.0))
                                                .h(px(15.0))
                                                .rounded(px(4.0))
                                                .border_1()
                                                .border_color(if checked {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_border
                                                })
                                                .bg(if checked {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(10.5))
                                                .text_color(gpui::rgb(0x0f1218))
                                                .child(if checked { "✓" } else { "" }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_primary)
                                                .child(save_label),
                                        ),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .px(px(16.0))
                            .py(px(10.0))
                            .rounded_b(px(9.0))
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
