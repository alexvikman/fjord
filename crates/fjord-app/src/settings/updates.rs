//! Updates section: Stable/Nightly channel switcher and release installer.

use super::*;

impl SettingsModal {
    pub(super) fn render_updates(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let selected_channel = UpdateChannel::from_name(&self.draft.update_channel);
        let version_label = current_version_label();
        let install_mode = if can_self_install_for_channel(selected_channel) {
            "In-app updates enabled (Ed25519 signature + SHA-256 verified)"
        } else {
            "Manual installer mode (opens signed release page)"
        };

        let channel_card = |id: &'static str,
                            channel: UpdateChannel,
                            title: &'static str,
                            desc: &'static str| {
            let active = selected_channel == channel;
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(theme.modal_card_bg())
                .border_1()
                .border_color(if active {
                    theme.accent
                } else {
                    theme.modal_border()
                })
                .cursor_pointer()
                .hover(|h| h.border_color(theme.accent))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.draft.update_channel = channel.as_str().to_string();
                        this.mark_dirty(cx);
                        cx.emit(SettingsEvent::CheckUpdates(channel));
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_primary
                                })
                                .child(title),
                        )
                        .when(active, |row| {
                            row.child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(theme.accent),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(desc),
                )
        };

        let status_card: AnyElement = match &self.update_state {
            UpdateState::Idle => div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.text_secondary)
                        .child("Check GitHub Releases for a newer Stable or Nightly build."),
                )
                .child(
                    div()
                        .id("updates-check-btn")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(theme.accent)
                        .text_size(px(12.0))
                        .text_color(theme.accent_fg)
                        .cursor_pointer()
                        .hover(|h| h.opacity(0.9))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Check for Updates"),
                )
                .into_any_element(),
            UpdateState::Checking => div()
                .text_size(px(12.0))
                .text_color(theme.text_secondary)
                .child(format!(
                    "Checking GitHub Releases ({} channel)…",
                    selected_channel.label()
                ))
                .into_any_element(),
            UpdateState::UpToDate { checked_channel } => div()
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
                                .w(px(7.0))
                                .h(px(7.0))
                                .rounded_full()
                                .bg(theme.status_active),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(theme.text_primary)
                                .child(format!(
                                    "You are up to date on the {} channel.",
                                    checked_channel.label()
                                )),
                        ),
                )
                .child(
                    div()
                        .id("updates-recheck-btn")
                        .px(px(11.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(theme.tab_active_bg)
                        .border_1()
                        .border_color(theme.modal_border())
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .cursor_pointer()
                        .hover(|h| {
                            h.bg(theme.button_hover_bg)
                                .text_color(theme.text_primary)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Check Again"),
                )
                .into_any_element(),
            UpdateState::Available { release, .. } => {
                let rel_ver = release.display_version();
                let rel_url = release.html_url.clone();
                let can_install = can_self_install_release(release);
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.accent)
                                            .child(format!("Update available: {rel_ver}")),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(format!(
                                                "Tag {} · Ed25519 + SHA-256 verified",
                                                release.tag_name
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("updates-open-release-btn")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(theme.tab_active_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    open_release_url(&rel_url, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Release Notes"),
                                    )
                                    .child(
                                        div()
                                            .id("updates-install-btn")
                                            .px(px(12.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(theme.accent)
                                            .text_size(px(12.0))
                                            .text_color(theme.accent_fg)
                                            .cursor_pointer()
                                            .hover(|h| h.opacity(0.9))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    cx.emit(SettingsEvent::InstallUpdate(
                                                        selected_channel,
                                                    ));
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(if can_install {
                                                "Install & Restart"
                                            } else {
                                                "Download Installer"
                                            }),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
            UpdateState::Downloading { release, progress } => {
                let pct = (*progress * 100.0).clamp(0.0, 100.0);
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(12.0))
                            .child(
                                div()
                                    .text_color(theme.text_primary)
                                    .child(format!(
                                        "Downloading {} & verifying SHA-256…",
                                        release.display_version()
                                    )),
                            )
                            .child(
                                div()
                                    .text_color(theme.accent)
                                    .child(format!("{pct:.0}%")),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(6.0))
                            .rounded(px(3.0))
                            .bg(theme.chrome_bg)
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(pct / 100.0))
                                    .bg(theme.accent),
                            ),
                    )
                    .into_any_element()
            }
            UpdateState::ReadyToRestart(release) => div()
                .text_size(px(12.0))
                .text_color(theme.status_active)
                .child(format!(
                    "Installed {} — restarting Fjord…",
                    release.display_version()
                ))
                .into_any_element(),
            UpdateState::Failed(err) => div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(11.5))
                        .text_color(if theme.is_ui_dark() {
                            rgb(0xf87171)
                        } else {
                            rgb(0xc62828)
                        })
                        .child(err.clone()),
                )
                .child(
                    div()
                        .id("updates-retry-btn")
                        .flex_none()
                        .px(px(11.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(theme.tab_active_bg)
                        .border_1()
                        .border_color(theme.modal_border())
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .cursor_pointer()
                        .hover(|h| {
                            h.bg(theme.button_hover_bg)
                                .text_color(theme.text_primary)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |_, _, _, cx| {
                                cx.emit(SettingsEvent::CheckUpdates(selected_channel));
                                cx.stop_propagation();
                            }),
                        )
                        .child("Retry"),
                )
                .into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .text_color(theme.text_primary)
                            .child("Updates & Release Channel"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("Choose between Stable tagged releases and Nightly builds from main. You can switch between channels at any time."),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("INSTALLED VERSION"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .child(format!("Fjord {version_label}")),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(install_mode),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child("Release Channel"),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .gap(px(10.0))
                            .child(channel_card(
                                "channel-stable",
                                UpdateChannel::Stable,
                                "Stable",
                                "Tested semantic releases (vX.Y.Z). Recommended for daily reliability.",
                            ))
                            .child(channel_card(
                                "channel-nightly",
                                UpdateChannel::Nightly,
                                "Nightly",
                                "Latest green build from main. Switch back to Stable whenever you like.",
                            )),
                    ),
            )
            .child(
                div()
                    .id("updates-auto-check-toggle")
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.auto_check_updates = !this.draft.auto_check_updates;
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
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Automatically check for updates on startup"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("Checks GitHub Releases in the background without installing anything automatically."),
                            ),
                    )
                    .child(
                        div()
                            .px(px(10.0))
                            .py(px(3.0))
                            .rounded(px(12.0))
                            .bg(if self.draft.auto_check_updates {
                                theme.accent
                            } else {
                                theme.chrome_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if self.draft.auto_check_updates {
                                theme.accent_fg
                            } else {
                                theme.text_muted
                            })
                            .child(if self.draft.auto_check_updates {
                                "On"
                            } else {
                                "Off"
                            }),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .bg(theme.modal_card_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .child(status_card),
            )
            .into_any_element()
    }
}
