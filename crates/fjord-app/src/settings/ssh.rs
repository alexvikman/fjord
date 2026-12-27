//! SSH & Agent section: host key policy, default user, keepalive, and SSH agent status.

use super::*;

impl SettingsModal {
    pub(super) fn render_ssh(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let user_input = self.render_text_input(
            "settings-ssh-user-input",
            &self.default_user_buf,
            "Leave empty to use current OS username",
            ActiveField::DefaultSshUser,
            cx,
        );
        let strict = self.draft.host_key_policy == "strict";

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(12.0))
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(7.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(if self.agent_status.available {
                                        theme.status_active
                                    } else {
                                        rgb(0xe5c07b).into()
                                    }),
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
                                .child(detail),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Default SSH Username"),
                    )
                    .child(user_input),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Host Key Verification Policy (~/.ssh/known_hosts)"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("hk-tofu-btn")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(if !strict {
                                        theme.button_hover_bg
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if !strict {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if !strict {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.host_key_policy = "tofu".to_string();
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Prompt & Save (Interactive TOFU)"),
                            )
                            .child(
                                div()
                                    .id("hk-strict-btn")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(if strict {
                                        theme.button_hover_bg
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if strict {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if strict {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.host_key_policy = "strict".to_string();
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Strict (Known Hosts Only)"),
                            ),
                    ),
            )
            // SSH Keepalive interval
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child("SSH Keepalive Interval"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("Sends periodic SSH keepalive probes to prevent idle VPN/NAT disconnects."),
                    )
                    .child({
                        let current = self.draft.ssh_keepalive_secs;
                        let presets: &[(u16, &str)] = &[
                            (0, "Off"),
                            (15, "15s"),
                            (30, "30s"),
                            (60, "60s"),
                            (120, "120s"),
                        ];
                        let mut row = div().flex().flex_row().flex_wrap().gap(px(6.0));
                        for &(secs, label) in presets {
                            let active = current == secs;
                            row = row.child(
                                div()
                                    .id(SharedString::from(format!("ssh-keepalive-{secs}")))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.tab_active_bg
                                    } else {
                                        theme.badge_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.chrome_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if active {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.ssh_keepalive_secs = secs;
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(label),
                            );
                        }
                        row
                    }),
            )
            // Automatic SSH Session Logging
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .pt(px(6.0))
                    .border_t_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Automatic SSH Session Logging"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("Records plain-text session transcripts (0600 permissions) to Logs/sessions. You can also enable logging per host in the Connection Manager."),
                    )
                    .child(
                        div()
                            .id("ssh-auto-log-toggle")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(7.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(if self.draft.auto_log_ssh_sessions {
                                theme.accent
                            } else {
                                theme.chrome_border
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.auto_log_ssh_sessions =
                                        !this.draft.auto_log_ssh_sessions;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .child("Automatically log all SSH sessions"),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(if self.draft.auto_log_ssh_sessions {
                                        theme.accent
                                    } else {
                                        theme.badge_bg
                                    })
                                    .text_size(px(10.5))
                                    .text_color(if self.draft.auto_log_ssh_sessions {
                                        theme.accent_fg
                                    } else {
                                        theme.text_muted
                                    })
                                    .child(if self.draft.auto_log_ssh_sessions {
                                        "On"
                                    } else {
                                        "Off"
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("ssh-log-timestamps-toggle")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(10.0))
                            .py(px(7.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(if self.draft.session_log_timestamps {
                                theme.accent
                            } else {
                                theme.chrome_border
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.session_log_timestamps =
                                        !this.draft.session_log_timestamps;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .child("Prefix logged lines with UTC timestamps"),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(if self.draft.session_log_timestamps {
                                        theme.accent
                                    } else {
                                        theme.badge_bg
                                    })
                                    .text_size(px(10.5))
                                    .text_color(if self.draft.session_log_timestamps {
                                        theme.accent_fg
                                    } else {
                                        theme.text_muted
                                    })
                                    .child(if self.draft.session_log_timestamps {
                                        "On"
                                    } else {
                                        "Off"
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .child(
                                div()
                                    .id("ssh-open-session-logs-btn")
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.badge_bg)
                                    .border_1()
                                    .border_color(theme.chrome_border)
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|_, _, _, cx| {
                                            crate::diagnostics::open_session_logs_dir_in_file_manager();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Open Session Logs Folder"),
                            ),
                    ),
            )
            .into_any_element()
    }

}
