//! Keybindings section: interactive keystroke recorder and shortcut overrides.

use super::*;

impl SettingsModal {
    pub(super) fn render_keybindings(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let has_overrides = !self.draft.keybindings.is_empty();
        let recording = self.recording_keybinding;

        let mut container = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(theme.text_primary)
                                    .child("Keyboard Shortcuts"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Click Record, press a key combo with Cmd/Ctrl/Option, then click Save."),
                            ),
                    )
                    .when(has_overrides, |el| {
                        el.child(
                            div()
                                .id("kb-reset-all")
                                .px(px(9.0))
                                .py(px(4.0))
                                .rounded(px(5.0))
                                .bg(theme.badge_bg)
                                .border_1()
                                .border_color(theme.chrome_border)
                                .text_size(px(11.0))
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.keybindings.clear();
                                        this.recording_keybinding = None;
                                        this.mark_dirty(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Reset All"),
                        )
                    }),
            );

        let categories = ["Window & Tabs", "Panes", "SSH & Tools", "Terminal"];
        for cat in categories {
            let mut section = div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .pt(px(4.0))
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(cat),
                );

            for spec in KEYBINDING_SPECS.iter().filter(|s| s.category == cat) {
                let spec_id = spec.id;
                let is_recording = recording == Some(spec_id);
                let is_custom = self.draft.keybindings.contains_key(spec_id);
                let effective = spec.effective_key(&self.draft.keybindings);
                let display = if is_recording {
                    "Press shortcut… (Esc to cancel)".to_string()
                } else {
                    display_keystroke(effective)
                };

                section = section.child(
                    div()
                        .id(SharedString::from(format!("kb-row-{spec_id}")))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(if is_recording {
                            theme.tab_active_bg
                        } else {
                            theme.modal_card_bg()
                        })
                        .border_1()
                        .border_color(if is_recording {
                            theme.accent
                        } else {
                            theme.chrome_border
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .child(spec.label),
                                )
                                .when(is_custom, |el| {
                                    el.child(
                                        div()
                                            .px(px(5.0))
                                            .py(px(1.0))
                                            .rounded(px(3.0))
                                            .bg(theme.badge_bg)
                                            .text_size(px(9.5))
                                            .text_color(theme.accent)
                                            .child("Custom"),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id(SharedString::from(format!("kb-record-{spec_id}")))
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(5.0))
                                        .bg(if is_recording {
                                            theme.accent
                                        } else {
                                            theme.badge_bg
                                        })
                                        .border_1()
                                        .border_color(if is_recording {
                                            theme.accent
                                        } else {
                                            theme.chrome_border
                                        })
                                        .text_size(px(11.0))
                                        .text_color(if is_recording {
                                            theme.accent_fg
                                        } else {
                                            theme.text_primary
                                        })
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, window, cx| {
                                                this.active_field = ActiveField::None;
                                                if this.recording_keybinding == Some(spec_id) {
                                                    this.recording_keybinding = None;
                                                } else {
                                                    this.recording_keybinding = Some(spec_id);
                                                }
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(display),
                                )
                                .when(is_custom && !is_recording, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("kb-reset-{spec_id}")))
                                            .px(px(6.0))
                                            .py(px(3.0))
                                            .rounded(px(4.0))
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.draft.keybindings.remove(spec_id);
                                                    this.mark_dirty(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Reset"),
                                    )
                                }),
                        ),
                );
            }

            container = container.child(section);
        }

        container.into_any_element()
    }
}
