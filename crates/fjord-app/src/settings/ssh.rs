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
        let proxy_input = self.render_text_input(
            "settings-ssh-proxy-input",
            &self.default_ssh_proxy_buf,
            "Optional (e.g. http://proxy.corp:8080 or socks5://127.0.0.1:1080)",
            ActiveField::DefaultSshProxy,
            cx,
        );
        let kh_filter_input = self.render_text_input(
            "settings-kh-filter-input",
            &self.known_hosts_filter_buf,
            "Filter hostnames or fingerprints…",
            ActiveField::KnownHostsFilter,
            cx,
        );
        let strict = self.draft.host_key_policy == "strict";
        let vault_key_count = self.sidebar.read(cx).snapshot().ssh_keys.len();
        let vault_unlocked = self.vault_unlocked;
        let kh_query = self.known_hosts_filter_buf.text().trim().to_ascii_lowercase();
        let filtered_kh: Vec<KnownHostSummary> = self
            .known_hosts_entries
            .iter()
            .filter(|e| {
                kh_query.is_empty()
                    || e.pattern.to_ascii_lowercase().contains(&kh_query)
                    || e.fingerprint.to_ascii_lowercase().contains(&kh_query)
                    || e.algorithm.to_ascii_lowercase().contains(&kh_query)
            })
            .cloned()
            .collect();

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
            // Built-in Vault SSH Key Manager shortcut
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(7.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child(if vault_unlocked {
                                        format!("Encrypted Vault SSH Keys ({vault_key_count})")
                                    } else {
                                        "Encrypted Vault SSH Keys".to_string()
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Generate Ed25519 keys, import OpenSSH keys, and deploy public keys to hosts."),
                            ),
                    )
                    .child(
                        div()
                            .id("settings-open-ssh-keys-btn")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(theme.accent)
                            .text_size(px(11.5))
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_, _, _, cx| {
                                    cx.emit(SettingsEvent::OpenSshKeys);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if vault_unlocked {
                                "Manage SSH Keys…"
                            } else {
                                "Unlock Vault…"
                            }),
                    ),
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
            // Automatic Reconnect toggle
            .child(
                div()
                    .id("ssh-auto-reconnect-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(if self.draft.ssh_auto_reconnect {
                        theme.accent
                    } else {
                        theme.chrome_border
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.ssh_auto_reconnect = !this.draft.ssh_auto_reconnect;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .child("Auto-reconnect dropped SSH sessions & tunnels"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Automatically retry with exponential backoff after network drops. Turn off for strict MFA push hosts."),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .bg(if self.draft.ssh_auto_reconnect {
                                theme.accent
                            } else {
                                theme.badge_bg
                            })
                            .text_size(px(10.5))
                            .text_color(if self.draft.ssh_auto_reconnect {
                                theme.accent_fg
                            } else {
                                theme.text_muted
                            })
                            .child(if self.draft.ssh_auto_reconnect {
                                "On"
                            } else {
                                "Off"
                            }),
                    ),
            )
            // Default Outbound SSH Proxy (machine-local)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Default Outbound SSH Proxy (This Device)"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child("Fallback HTTP CONNECT or SOCKS5 proxy used when a host has no per-host proxy. Stored locally only."),
                    )
                    .child(proxy_input)
                    .when_some(self.ssh_proxy_error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(11.0))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    }),
            )
            // Known Hosts Manager (~/.ssh/known_hosts)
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
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child(format!(
                                        "Known Hosts (~/.ssh/known_hosts · {})",
                                        self.known_hosts_entries.len()
                                    )),
                            )
                            .child(
                                div()
                                    .id("settings-kh-refresh-btn")
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(theme.badge_bg)
                                    .border_1()
                                    .border_color(theme.chrome_border)
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.refresh_known_hosts(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Refresh"),
                            ),
                    )
                    .child(kh_filter_input)
                    .when_some(self.known_hosts_error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(11.0))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    })
                    .child(
                        div()
                            .id("settings-kh-list")
                            .max_h(px(180.0))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .when(filtered_kh.is_empty(), |el| {
                                el.child(
                                    div()
                                        .p(px(8.0))
                                        .rounded(px(6.0))
                                        .bg(theme.chrome_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child(if self.known_hosts_entries.is_empty() {
                                            "No entries recorded in ~/.ssh/known_hosts yet."
                                        } else {
                                            "No known_hosts entries match your filter."
                                        }),
                                )
                            })
                            .children(filtered_kh.into_iter().take(100).map(|entry| {
                                let line_no = entry.line;
                                let tag = if entry.is_cert_authority {
                                    " · @cert-authority"
                                } else if entry.is_revoked {
                                    " · @revoked"
                                } else {
                                    ""
                                };
                                let short_fp: String = entry.fingerprint.chars().take(24).collect();
                                let subtitle = format!(
                                    "{} · {}…{} (line {line_no})",
                                    entry.algorithm, short_fp, tag
                                );
                                let t = theme.clone();
                                div()
                                    .id(("kh-entry", line_no))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .px(px(9.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.chrome_bg)
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .min_w_0()
                                            .flex_1()
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_size(px(11.5))
                                                    .text_color(t.text_primary)
                                                    .child(entry.pattern),
                                            )
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_muted)
                                                    .child(subtitle),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id(("kh-rm", line_no))
                                            .px(px(7.0))
                                            .py(px(3.0))
                                            .rounded(px(4.0))
                                            .bg(t.badge_bg)
                                            .text_size(px(10.5))
                                            .text_color(t.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(t.button_hover_bg)
                                                    .text_color(rgb(0xe06c75))
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.remove_known_host_entry(line_no, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Remove"),
                                    )
                            })),
                    ),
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
