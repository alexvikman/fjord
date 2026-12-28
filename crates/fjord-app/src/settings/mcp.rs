//! MCP Server settings section (strictly machine-local security policy).

use super::*;
use crate::mcp::broker::global_broker;

impl SettingsModal {
    pub(super) fn render_mcp(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let broker = global_broker();
        let shared_count = broker.list_shared_sessions().len();
        let active_ops = broker.active_operation_count();

        let exe_path = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "fjord-app".to_string());
        let config_snippet = serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "fjord": {
                    "command": exe_path,
                    "args": ["mcp"]
                }
            }
        }))
        .unwrap_or_default();
        let snippet_for_copy = config_snippet.clone();

        let grant_presets: &[(u16, &'static str)] = &[
            (5, "5 min"),
            (15, "15 min"),
            (30, "30 min"),
            (60, "60 min"),
        ];

        type ToggleHandler = Box<dyn Fn(&mut SettingsModal, &mut Context<SettingsModal>)>;
        let toggle_row = |id: &'static str,
                          title: &'static str,
                          desc: &'static str,
                          checked: bool,
                          on_toggle: ToggleHandler| {
            div()
                .id(id)
                .w_full()
                .min_w_0()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(theme.modal_card_bg())
                .border_1()
                .border_color(theme.modal_border())
                .flex()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .cursor_pointer()
                .hover(|h| h.border_color(theme.accent))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        on_toggle(this, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(desc),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(34.0))
                        .h(px(19.0))
                        .rounded_full()
                        .p(px(2.0))
                        .bg(if checked {
                            theme.accent
                        } else {
                            theme.chrome_border
                        })
                        .flex()
                        .items_center()
                        .when(checked, |d| d.justify_end())
                        .child(
                            div()
                                .w(px(15.0))
                                .h(px(15.0))
                                .rounded_full()
                                .bg(rgb(0xffffff)),
                        ),
                )
        };

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(16.0))
            // Security note banner
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child("Machine-Local Security Policy"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child("MCP settings stay strictly in local config.json (never synced via cloud folders). AI clients can only see panes you explicitly share, every command or file diff requires approval in Fjord, and locking the vault immediately revokes all MCP access."),
                    ),
            )
            // Master toggle
            .child(toggle_row(
                "mcp-toggle-enabled",
                "Enable Built-in MCP Server",
                "Allow local MCP clients (via `fjord-app mcp`) to connect over Fjord's private authenticated MCP socket.",
                self.draft.mcp_enabled,
                Box::new(|this, cx| {
                    this.draft.mcp_enabled = !this.draft.mcp_enabled;
                    this.mark_dirty(cx);
                }),
            ))
            // Default grant duration
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Default Share Duration"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("Shared panes automatically expire after this duration unless revoked earlier."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .children(grant_presets.iter().map(|&(mins, label)| {
                                let active = self.draft.mcp_default_grant_mins == mins;
                                div()
                                    .id(("mcp-grant-preset", mins as usize))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.modal_border()
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if active {
                                        theme.accent_fg
                                    } else {
                                        theme.text_primary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.mcp_default_grant_mins = mins;
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(label)
                            })),
                    ),
            )
            // Local sessions toggle
            .child(toggle_row(
                "mcp-toggle-local",
                "Allow Sharing Local Terminal Tabs",
                "Permit manually sharing local shell tabs in addition to remote SSH sessions. Local commands run as scrubbed child processes with a prominent LOCAL warning badge and never touch Fjord's config or vault.",
                self.draft.mcp_allow_local_sessions,
                Box::new(|this, cx| {
                    this.draft.mcp_allow_local_sessions = !this.draft.mcp_allow_local_sessions;
                    this.mark_dirty(cx);
                }),
            ))
            // Read-only auto-approve toggle
            .child(toggle_row(
                "mcp-toggle-ro-auto",
                "Allow Per-Session Safe Read-Only Auto-Approve",
                "Permit opting individual shared sessions into fail-closed read-only auto-approval (strict allowlist with no shell metacharacters, no sudo, and forced manual prompts on sensitive paths like ~/.ssh or .env).",
                self.draft.mcp_allow_readonly_auto_approve,
                Box::new(|this, cx| {
                    this.draft.mcp_allow_readonly_auto_approve =
                        !this.draft.mcp_allow_readonly_auto_approve;
                    this.mark_dirty(cx);
                }),
            ))
            // Live status & kill switch
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Active MCP Grants"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child(format!(
                                        "{shared_count} shared pane(s) · {active_ops} running operation(s)"
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("mcp-settings-revoke-all")
                            .flex_none()
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(0xdc2626))
                            .text_size(px(11.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .hover(|h| h.opacity(0.9))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    global_broker()
                                        .revoke_all("Revoked from Settings → MCP Server");
                                    this.status_note =
                                        Some("Revoked all active MCP sessions and operations.".to_string());
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Revoke All"),
                    ),
            )
            // Client configuration snippet
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("MCP Client Configuration"),
                            )
                            .child(
                                div()
                                    .id("mcp-copy-snippet")
                                    .flex_none()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(theme.tab_active_bg)
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .text_size(px(11.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.border_color(theme.accent))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                                snippet_for_copy.clone(),
                                            ));
                                            this.status_note = Some(
                                                "Copied MCP client JSON configuration to clipboard."
                                                    .to_string(),
                                            );
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Copy JSON"),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .overflow_hidden()
                            .p(px(10.0))
                            .rounded(px(6.0))
                            .bg(theme.chrome_bg)
                            .border_1()
                            .border_color(theme.modal_border())
                            .text_size(px(11.0))
                            .text_color(theme.text_primary)
                            .flex()
                            .flex_col()
                            .gap(px(1.5))
                            .children(config_snippet.lines().map(|line| {
                                div().w_full().min_w_0().child(line.to_string())
                            })),
                    ),
            )
            .into_any_element()
    }
}
