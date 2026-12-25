//! Live per-session SSH protocol event log modal (host key, auth, channel, signals, rekey).

use gpui::{
    App, ClipboardItem, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    ScrollHandle, SharedString, Window, div, prelude::*, px, rgba,
};

use crate::theme::Theme;

/// Events emitted by [`SshEventLogModal`].
#[derive(Debug, Clone, Copy)]
pub enum SshEventLogEvent {
    Refresh,
    TriggerRekey,
    Close,
}

/// Modal dialog showing the live protocol event log for the active SSH session.
pub struct SshEventLogModal {
    theme: Theme,
    ui_font_family: SharedString,
    mono_font_family: SharedString,
    focus_handle: FocusHandle,
    scroll_handle: ScrollHandle,
    needs_initial_focus: bool,
    target_label: String,
    lines: Vec<String>,
    copied_notice: bool,
}

impl EventEmitter<SshEventLogEvent> for SshEventLogModal {}

impl Focusable for SshEventLogModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SshEventLogModal {
    pub fn new(
        theme: Theme,
        ui_font_family: SharedString,
        mono_font_family: SharedString,
        target_label: String,
        lines: Vec<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        Self {
            theme,
            ui_font_family,
            mono_font_family,
            focus_handle,
            scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
            target_label,
            lines,
            copied_notice: false,
        }
    }

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn set_lines(&mut self, lines: Vec<String>, cx: &mut Context<Self>) {
        self.lines = lines;
        self.copied_notice = false;
        cx.notify();
    }

    fn copy_log(&mut self, cx: &mut Context<Self>) {
        let mut text = format!("SSH Event Log ({})\n", self.target_label);
        for line in &self.lines {
            text.push_str(line);
            text.push('\n');
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.copied_notice = true;
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;
        let primary = if cfg!(target_os = "macos") {
            mods.platform && !mods.control && !mods.alt
        } else {
            mods.control && !mods.platform && !mods.alt
        };
        if key == "escape" {
            cx.emit(SshEventLogEvent::Close);
            cx.stop_propagation();
        } else if primary && key.eq_ignore_ascii_case("c") {
            self.copy_log(cx);
            cx.stop_propagation();
        } else if key.eq_ignore_ascii_case("r") && !mods.control && !mods.platform && !mods.alt {
            cx.emit(SshEventLogEvent::Refresh);
            cx.stop_propagation();
        }
    }
}

impl Render for SshEventLogModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let copy_label = if self.copied_notice {
            "Copied"
        } else {
            "Copy Log"
        };

        div()
            .id("ssh-event-log-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(rgba(0x090b10c0))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(72.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|_, _, _, cx| {
                    cx.emit(SshEventLogEvent::Close);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("ssh-event-log-card")
                    .w(px(660.0))
                    .max_w(px(660.0))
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
                                            .child("SSH Event Log"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(self.target_label.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id("ssh-event-log-close")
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
                                        cx.listener(|_, _, _, cx| {
                                            cx.emit(SshEventLogEvent::Close);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    )
                    .child(
                        div()
                            .id("ssh-event-log-scroll")
                            .track_scroll(&self.scroll_handle)
                            .h(px(320.0))
                            .overflow_y_scroll()
                            .restrict_scroll_to_axis()
                            .p(px(14.0))
                            .bg(theme.terminal_bg)
                            .font_family(self.mono_font_family.clone())
                            .text_size(px(11.5))
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .when(self.lines.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_color(theme.text_muted)
                                        .child("No SSH protocol events recorded yet."),
                                )
                            })
                            .children(self.lines.iter().enumerate().map(|(idx, line)| {
                                div()
                                    .id(("ssh-evt-row", idx))
                                    .text_color(theme.text_secondary)
                                    .child(line.clone())
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(16.0))
                            .py(px(10.0))
                            .bg(theme.chrome_bg)
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("ssh-event-log-rekey")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(theme.tab_hover_bg)
                                            .border_1()
                                            .border_color(theme.chrome_border)
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(SshEventLogEvent::TriggerRekey);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Rekey Transport"),
                                    )
                                    .child(
                                        div()
                                            .id("ssh-event-log-refresh")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(theme.tab_hover_bg)
                                            .border_1()
                                            .border_color(theme.chrome_border)
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(SshEventLogEvent::Refresh);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Refresh"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("ssh-event-log-copy")
                                            .px(px(11.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(theme.tab_hover_bg)
                                            .border_1()
                                            .border_color(theme.chrome_border)
                                            .text_size(px(11.5))
                                            .text_color(theme.text_primary)
                                            .cursor_pointer()
                                            .hover(|h| h.bg(theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.copy_log(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(copy_label),
                                    )
                                    .child(
                                        div()
                                            .id("ssh-event-log-done")
                                            .px(px(12.0))
                                            .py(px(5.0))
                                            .rounded(px(5.0))
                                            .bg(theme.accent)
                                            .text_size(px(11.5))
                                            .text_color(theme.accent_fg)
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(SshEventLogEvent::Close);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Close"),
                                    ),
                            ),
                    ),
            )
    }
}
