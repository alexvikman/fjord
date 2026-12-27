//! SFTP section: date format, folder sorting mode, and visible file list columns.

use super::*;

impl SettingsModal {
    pub(super) fn render_sftp(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_readable = self.draft.sftp_date_format != "iso";
        let folders_first = self.draft.sftp_folders_first;
        let col_size = self.draft.sftp_col_size;
        let col_date = self.draft.sftp_col_date;
        let col_kind = self.draft.sftp_col_kind;
        let col_perms = self.draft.sftp_col_permissions;
        let max_concurrent = self.draft.sftp_max_concurrent.clamp(1, 8);
        let show_hidden = self.draft.sftp_show_hidden;
        let conflict_policy = fjord_vault::normalize_sftp_conflict_policy(&self.draft.sftp_conflict_policy);
        let allow_scp = self.draft.sftp_allow_scp_fallback;

        let date_card = |id: &'static str,
                         title: &'static str,
                         example: &'static str,
                         active: bool,
                         fmt_val: &'static str| {
            div()
                .id(id)
                .flex_1()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(if active {
                    theme.tab_active_bg
                } else {
                    theme.modal_card_bg()
                })
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .cursor_pointer()
                .hover(|h| h.bg(theme.button_hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.draft.sftp_date_format = fmt_val.to_string();
                        this.dirty = true;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if active {
                            theme.accent
                        } else {
                            theme.text_primary
                        })
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(example),
                )
        };

        let col_chip = |id: &'static str, label: &'static str, active: bool| {
            div()
                .id(id)
                .px(px(12.0))
                .h(px(30.0))
                .rounded(px(6.0))
                .bg(if active {
                    theme.accent
                } else {
                    theme.tab_hover_bg
                })
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(12.0))
                .text_color(if active {
                    theme.accent_fg
                } else {
                    theme.text_secondary
                })
                .cursor_pointer()
                .hover(|h| {
                    if active {
                        h.opacity(0.92)
                    } else {
                        h.bg(theme.button_hover_bg)
                            .text_color(theme.text_primary)
                    }
                })
                .child(if active { format!("✓ {label}") } else { label.to_string() })
        };

        div()
            .flex()
            .flex_col()
            .gap(px(20.0))
            // Date & time format
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.text_primary)
                            .child("Date & Time Format"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("Displayed in your local timezone, left-aligned in the Date column."),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(date_card(
                                "sftp-date-readable",
                                "Readable",
                                "21 Dec 2026 at 14:01",
                                is_readable,
                                "readable",
                            ))
                            .child(date_card(
                                "sftp-date-iso",
                                "ISO 8601",
                                "2026-12-21 14:01",
                                !is_readable,
                                "iso",
                            )),
                    ),
            )
            // Sorting
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Keep Folders on Top"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child(if folders_first {
                                        "Folders are grouped above regular files when sorting."
                                    } else {
                                        "Folders and files are sorted together in a single unified list."
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-toggle-folders-first")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(if folders_first {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .border_1()
                            .border_color(if folders_first {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .text_color(if folders_first {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_folders_first = !this.draft.sftp_folders_first;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if folders_first { "On" } else { "Off" }),
                    ),
            )
            // Visible columns
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Visible Columns"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Name is always shown. You can also right-click any SFTP column header to toggle columns."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(col_chip("sftp-col-size", "Size", col_size).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_size = !this.draft.sftp_col_size;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(col_chip("sftp-col-date", "Date", col_date).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_date = !this.draft.sftp_col_date;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(col_chip("sftp-col-kind", "Kind", col_kind).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_col_kind = !this.draft.sftp_col_kind;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(
                                col_chip("sftp-col-perms", "Permissions", col_perms).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.sftp_col_permissions =
                                            !this.draft.sftp_col_permissions;
                                        this.dirty = true;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                            ),
                    ),
            )
            // Simultaneous transfers
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Simultaneous Transfers"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Parallel SFTP channels multiplexed over the shared SSH session. Higher values speed up batches of small files; lower values help on servers with strict session limits."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .children([1u8, 2, 4, 6, 8].into_iter().map(|count| {
                                let active = max_concurrent == count;
                                div()
                                    .id(("sftp-max-concurrent", usize::from(count)))
                                    .px(px(14.0))
                                    .h(px(30.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.accent
                                    } else {
                                        theme.tab_hover_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.modal_border()
                                    })
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.0))
                                    .text_color(if active {
                                        theme.accent_fg
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .hover(|h| {
                                        if active {
                                            h.opacity(0.92)
                                        } else {
                                            h.bg(theme.button_hover_bg)
                                                .text_color(theme.text_primary)
                                        }
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.sftp_max_concurrent = count;
                                            this.dirty = true;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if count == 4 {
                                        "4 (Default)".to_string()
                                    } else {
                                        count.to_string()
                                    })
                            })),
                    ),
            )
            // Default Transfer Conflict Policy
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Default Transfer Conflict Policy"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Action taken when an uploaded or downloaded file already exists at the destination."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .children(
                                [
                                    ("ask", "Ask (Default)"),
                                    ("overwrite", "Overwrite"),
                                    ("resume", "Resume"),
                                    ("overwrite_if_newer", "Overwrite if Newer"),
                                    ("skip", "Skip"),
                                ]
                                .into_iter()
                                .map(|(id, label)| {
                                    let active = conflict_policy == id;
                                    div()
                                        .id(SharedString::from(format!("sftp-conflict-{id}")))
                                        .px(px(12.0))
                                        .h(px(30.0))
                                        .rounded(px(6.0))
                                        .bg(if active {
                                            theme.accent
                                        } else {
                                            theme.tab_hover_bg
                                        })
                                        .border_1()
                                        .border_color(if active {
                                            theme.accent
                                        } else {
                                            theme.modal_border()
                                        })
                                        .flex()
                                        .items_center()
                                        .text_size(px(12.0))
                                        .text_color(if active {
                                            theme.accent_fg
                                        } else {
                                            theme.text_secondary
                                        })
                                        .cursor_pointer()
                                        .hover(|h| {
                                            if active {
                                                h.opacity(0.92)
                                            } else {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            }
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.draft.sftp_conflict_policy = id.to_string();
                                                this.dirty = true;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(label)
                                }),
                            ),
                    ),
            )
            // Show Hidden Files by Default
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Show Hidden Files by Default"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Display dotfiles (starting with '.') when opening new SFTP file browser tabs."),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-toggle-show-hidden")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(if show_hidden {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .border_1()
                            .border_color(if show_hidden {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .text_color(if show_hidden {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_show_hidden = !this.draft.sftp_show_hidden;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if show_hidden { "On" } else { "Off" }),
                    ),
            )
            // Automatic SCP Fallback
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("Automatic SCP Fallback"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("Fall back to SCP transfers and POSIX listing on routers or minimal servers without an SFTP subsystem."),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-toggle-scp-fallback")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(if allow_scp {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .border_1()
                            .border_color(if allow_scp {
                                theme.accent
                            } else {
                                theme.modal_border()
                            })
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .text_color(if allow_scp {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.sftp_allow_scp_fallback =
                                        !this.draft.sftp_allow_scp_fallback;
                                    this.dirty = true;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if allow_scp { "Auto SFTP → SCP" } else { "SFTP Only" }),
                    ),
            )
            .into_any_element()
    }

}
