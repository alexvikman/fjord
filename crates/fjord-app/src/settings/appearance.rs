//! Appearance section: per-surface themes (Main Window, SFTP, Settings) and terminal color schemes.

use super::*;

impl SettingsModal {
    pub(super) fn render_ui_theme_grid(
        &self,
        target: AppearanceTarget,
        selected_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let theme = self.theme.clone();
        let id_prefix: &'static str = match target {
            AppearanceTarget::MainWindow => "set-ui-main",
            AppearanceTarget::Sftp => "set-ui-sftp",
            AppearanceTarget::Settings => "set-ui-settings",
        };
        let mut ui_rows = Vec::new();
        for (row_idx, chunk) in UI_THEMES.chunks(3).enumerate() {
            let mut cells = Vec::new();
            for (col_idx, ui) in chunk.iter().enumerate() {
                let idx = row_idx * 3 + col_idx;
                let ui_id = ui.id.to_string();
                let selected = selected_id == Some(ui.id);
                let t = theme.clone();
                cells.push(
                    div()
                        .id((id_prefix, idx))
                        .flex_1()
                        .min_w_0()
                        .p(px(9.0))
                        .rounded(px(7.0))
                        .bg(if selected {
                            t.button_hover_bg
                        } else {
                            t.chrome_bg
                        })
                        .border_1()
                        .border_color(if selected { t.accent } else { t.tab_border })
                        .cursor_pointer()
                        .hover(|h| h.bg(t.tab_hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                match target {
                                    AppearanceTarget::MainWindow => {
                                        this.draft.ui_theme = ui_id.clone();
                                    }
                                    AppearanceTarget::Sftp => {
                                        this.draft.sftp_theme = Some(ui_id.clone());
                                    }
                                    AppearanceTarget::Settings => {
                                        this.draft.settings_theme = Some(ui_id.clone());
                                    }
                                }
                                this.preview_theme(cx);
                                cx.stop_propagation();
                            }),
                        )
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .min_w_0()
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(t.text_primary)
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .child(ui.name),
                                        )
                                        .when(ui.is_light, |el| {
                                            el.child(
                                                div()
                                                    .flex_none()
                                                    .px(px(5.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.badge_bg)
                                                    .border_1()
                                                    .border_color(t.chrome_border)
                                                    .text_size(px(9.0))
                                                    .text_color(t.text_secondary)
                                                    .child("Light"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_chrome))
                                                .border_1()
                                                .border_color(t.tab_border),
                                        )
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_surface))
                                                .border_1()
                                                .border_color(t.tab_border),
                                        )
                                        .child(
                                            div()
                                                .w(px(10.0))
                                                .h(px(10.0))
                                                .rounded(px(3.0))
                                                .bg(rgb(ui.preview_accent)),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(t.text_muted)
                                .child(ui.description),
                        ),
                );
            }
            let mut pad = 0usize;
            while cells.len() < 3 {
                cells.push(
                    div()
                        .id((id_prefix, 100 + row_idx * 3 + pad))
                        .flex_1()
                        .min_w_0(),
                );
                pad += 1;
            }
            ui_rows.push(
                div()
                    .flex()
                    .w_full()
                    .gap(px(8.0))
                    .children(cells)
                    .into_any_element(),
            );
        }
        ui_rows
    }

    pub(super) fn render_match_main_card(
        &self,
        target: AppearanceTarget,
        is_matching: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let t = self.theme.clone();
        let main_ui = UI_THEMES
            .iter()
            .find(|u| u.id == self.draft.ui_theme)
            .unwrap_or(&UI_THEMES[0]);
        let id: &'static str = match target {
            AppearanceTarget::Sftp => "set-sftp-match-main",
            AppearanceTarget::Settings => "set-settings-match-main",
            AppearanceTarget::MainWindow => "set-main-match-main",
        };
        div()
            .id(id)
            .w_full()
            .px(px(11.0))
            .py(px(9.0))
            .rounded(px(7.0))
            .bg(if is_matching {
                t.button_hover_bg
            } else {
                t.chrome_bg
            })
            .border_1()
            .border_color(if is_matching { t.accent } else { t.tab_border })
            .cursor_pointer()
            .hover(|h| h.bg(t.tab_hover_bg))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    match target {
                        AppearanceTarget::Sftp => this.draft.sftp_theme = None,
                        AppearanceTarget::Settings => this.draft.settings_theme = None,
                        AppearanceTarget::MainWindow => {}
                    }
                    this.preview_theme(cx);
                    cx.stop_propagation();
                }),
            )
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
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.text_primary)
                                    .child("Match Main Window"),
                            )
                            .child(
                                div()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(t.badge_bg)
                                    .border_1()
                                    .border_color(t.chrome_border)
                                    .text_size(px(9.5))
                                    .text_color(t.text_secondary)
                                    .child(main_ui.name),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(t.text_muted)
                            .child("Automatically follow the Main Window & Terminal theme"),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(3.0))
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_chrome))
                            .border_1()
                            .border_color(t.tab_border),
                    )
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_surface))
                            .border_1()
                            .border_color(t.tab_border),
                    )
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(rgb(main_ui.preview_accent)),
                    ),
            )
            .into_any_element()
    }

    pub(super) fn render_sftp_preview(&self, sftp_theme: &Theme, preview_mono: SharedString) -> AnyElement {
        let sftp_name = UI_THEMES
            .iter()
            .find(|u| u.id == sftp_theme.ui_theme_id)
            .map(|u| u.name)
            .unwrap_or("Slate");
        let is_override = self.draft.sftp_theme.is_some();
        let row_item = |icon: &'static str,
                        name: &'static str,
                        size: &'static str,
                        selected: bool,
                        is_dir: bool| {
            div()
                .h(px(23.0))
                .px(px(8.0))
                .bg(if selected {
                    sftp_theme.tab_active_bg
                } else {
                    sftp_theme.modal_bg()
                })
                .border_b_1()
                .border_color(sftp_theme.chrome_border)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(if is_dir {
                                    sftp_theme.accent
                                } else {
                                    sftp_theme.text_muted
                                })
                                .child(icon),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(sftp_theme.text_primary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(name),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .font_family(preview_mono.clone())
                        .text_size(px(10.0))
                        .text_color(sftp_theme.text_muted)
                        .child(size),
                )
        };

        div()
            .w_full()
            .rounded(px(9.0))
            .overflow_hidden()
            .border_1()
            .border_color(sftp_theme.modal_border())
            .bg(sftp_theme.modal_bg())
            .flex()
            .flex_col()
            // Top SFTP toolbar
            .child(
                div()
                    .w_full()
                    .h(px(32.0))
                    .px(px(10.0))
                    .bg(sftp_theme.modal_sidebar_bg())
                    .border_b_1()
                    .border_color(sftp_theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(sftp_theme.status_active),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(sftp_theme.text_primary)
                                    .child("SFTP · prod-eu-01"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(sftp_theme.text_muted)
                            .child(if is_override {
                                format!("{sftp_name} (Override)")
                            } else {
                                format!("{sftp_name} (Match Main)")
                            }),
                    ),
            )
            // Dual-pane file lists
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    // Remote pane
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .border_r_1()
                            .border_color(sftp_theme.modal_border())
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .h(px(26.0))
                                    .px(px(8.0))
                                    .bg(sftp_theme.modal_card_bg())
                                    .border_b_1()
                                    .border_color(sftp_theme.chrome_border)
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(9.5))
                                            .text_color(sftp_theme.accent)
                                            .child("REMOTE"),
                                    )
                                    .child(
                                        div()
                                            .font_family(preview_mono.clone())
                                            .text_size(px(10.0))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("/var/www/app"),
                                    ),
                            )
                            .child(row_item("▸", "releases", "—", false, true))
                            .child(row_item("▸", "shared", "—", false, true))
                            .child(row_item("·", "docker-compose.yml", "4.2 KB", true, false))
                            .child(row_item("·", ".env.production", "1.1 KB", false, false)),
                    )
                    // Local pane
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .h(px(26.0))
                                    .px(px(8.0))
                                    .bg(sftp_theme.modal_card_bg())
                                    .border_b_1()
                                    .border_color(sftp_theme.chrome_border)
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(9.5))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("LOCAL"),
                                    )
                                    .child(
                                        div()
                                            .font_family(preview_mono.clone())
                                            .text_size(px(10.0))
                                            .text_color(sftp_theme.text_secondary)
                                            .child("~/Projects/app"),
                                    ),
                            )
                            .child(row_item("▸", "dist", "—", false, true))
                            .child(row_item("▸", "src", "—", false, true))
                            .child(row_item("·", "Cargo.toml", "2.4 KB", false, false))
                            .child(row_item("·", "release.tar.gz", "18.6 MB", false, false)),
                    ),
            )
            // Bottom queue/log bar
            .child(
                div()
                    .h(px(24.0))
                    .px(px(10.0))
                    .bg(sftp_theme.modal_sidebar_bg())
                    .border_t_1()
                    .border_color(sftp_theme.modal_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .text_size(px(10.0))
                            .child(
                                div()
                                    .text_color(sftp_theme.text_primary)
                                    .child("Transfer Queue (0)"),
                            )
                            .child(
                                div()
                                    .text_color(sftp_theme.text_muted)
                                    .child("Activity Log"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(sftp_theme.text_muted)
                            .child("Connected · SFTP v3"),
                    ),
            )
            .into_any_element()
    }

    pub(super) fn render_appearance(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let main_theme = Theme::compose(
            &self.draft.ui_theme,
            &self.draft.color_scheme,
            &self.schemes,
        );
        let sftp_theme = Theme::resolve_surface(
            self.draft.sftp_theme.as_deref(),
            &self.draft.ui_theme,
            &self.draft.color_scheme,
            &self.schemes,
        );
        let themes_dir = custom_themes_dir().to_string_lossy().into_owned();

        let active_ui_name = UI_THEMES
            .iter()
            .find(|u| u.id == self.draft.ui_theme)
            .map(|u| u.name)
            .unwrap_or("Slate");
        let active_scheme_name = self
            .schemes
            .iter()
            .find(|s| s.id == self.draft.color_scheme)
            .map(|s| s.name.as_str())
            .unwrap_or("Slate Dark");
        let sftp_override_name = self
            .draft
            .sftp_theme
            .as_deref()
            .and_then(|id| UI_THEMES.iter().find(|u| u.id == id).map(|u| u.name));
        let settings_override_name = self
            .draft
            .settings_theme
            .as_deref()
            .and_then(|id| UI_THEMES.iter().find(|u| u.id == id).map(|u| u.name));

        let preview_mono: SharedString = self
            .draft
            .font_family
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| self.mono_fonts.first().cloned())
            .unwrap_or_else(|| resolve_startup_mono_font_family(None))
            .into();

        // Top 3-tab surface switcher: Main Window & Terminal | SFTP Browser | Settings
        let surface_tab = |id: &'static str,
                           target: AppearanceTarget,
                           title: &'static str,
                           subtitle: String,
                           has_override: bool,
                           cx: &mut Context<Self>| {
            let active = self.appearance_target == target;
            let t = theme.clone();
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .px(px(11.0))
                .py(px(8.0))
                .rounded(px(7.0))
                .bg(if active {
                    t.button_hover_bg
                } else {
                    t.modal_card_bg()
                })
                .border_1()
                .border_color(if active { t.accent } else { t.modal_border() })
                .cursor_pointer()
                .hover(|h| h.bg(t.tab_hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.appearance_target = target;
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.text_primary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(title),
                        )
                        .when(has_override, |el| {
                            el.child(
                                div()
                                    .flex_none()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(t.accent),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(10.0))
                        .text_color(if active {
                            t.text_secondary
                        } else {
                            t.text_muted
                        })
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(subtitle),
                )
        };

        let surface_switcher = div()
            .w_full()
            .flex()
            .gap(px(8.0))
            .child(surface_tab(
                "appearance-tab-main",
                AppearanceTarget::MainWindow,
                "Main Window & Terminal",
                format!("{active_ui_name} · {active_scheme_name}"),
                false,
                cx,
            ))
            .child(surface_tab(
                "appearance-tab-sftp",
                AppearanceTarget::Sftp,
                "SFTP Browser",
                sftp_override_name
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Match Main".to_string()),
                sftp_override_name.is_some(),
                cx,
            ))
            .child(surface_tab(
                "appearance-tab-settings",
                AppearanceTarget::Settings,
                "Settings",
                settings_override_name
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Match Main".to_string()),
                settings_override_name.is_some(),
                cx,
            ));

        let content: AnyElement = match self.appearance_target {
            AppearanceTarget::MainWindow => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::MainWindow,
                    Some(self.draft.ui_theme.as_str()),
                    cx,
                );

                let mut scheme_rows = Vec::new();
                for (row_idx, chunk) in self.schemes.chunks(3).enumerate() {
                    let mut cells = Vec::new();
                    for (col_idx, scheme) in chunk.iter().enumerate() {
                        let idx = row_idx * 3 + col_idx;
                        let scheme_id = scheme.id.clone();
                        let selected = self.draft.color_scheme == scheme.id;
                        let t = theme.clone();
                        let p = &scheme.palette;

                        cells.push(
                            div()
                                .id(("set-scheme", idx))
                                .flex_1()
                                .min_w_0()
                                .p(px(8.0))
                                .rounded(px(7.0))
                                .bg(if selected {
                                    t.button_hover_bg
                                } else {
                                    t.chrome_bg
                                })
                                .border_1()
                                .border_color(if selected { t.accent } else { t.tab_border })
                                .cursor_pointer()
                                .hover(|h| h.bg(t.tab_hover_bg))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.draft.color_scheme = scheme_id.clone();
                                        this.preview_theme(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .flex()
                                .flex_col()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .h(px(22.0))
                                        .px(px(6.0))
                                        .rounded(px(4.0))
                                        .bg(rgb(p.background.to_hex()))
                                        .border_1()
                                        .border_color(t.chrome_border)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(rgb(p.foreground.to_hex()))
                                                .child("$_"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(3.0))
                                                .child(swatch_dot(p.ansi[1].to_hex()))
                                                .child(swatch_dot(p.ansi[2].to_hex()))
                                                .child(swatch_dot(p.ansi[3].to_hex()))
                                                .child(swatch_dot(p.ansi[4].to_hex()))
                                                .child(swatch_dot(p.ansi[5].to_hex()))
                                                .child(swatch_dot(p.ansi[6].to_hex())),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(t.text_primary)
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .child(scheme.name.clone()),
                                        )
                                        .when(scheme.is_custom, |el| {
                                            el.child(
                                                div()
                                                    .text_size(px(9.0))
                                                    .text_color(t.accent)
                                                    .child("JSON"),
                                            )
                                        }),
                                ),
                        );
                    }
                    while cells.len() < 3 {
                        cells.push(
                            div()
                                .id(("set-scheme-pad", row_idx * 10 + cells.len()))
                                .flex_1(),
                        );
                    }
                    scheme_rows.push(div().flex().w_full().gap(px(8.0)).children(cells));
                }

                let p = &main_theme.terminal_palette;
                let preview_full_tabs = self.draft.full_width_tabs;
                let preview_seamless = self.draft.seamless_panes;
                let preview_terminal_content = div()
                    .w_full()
                    .px(px(12.0))
                    .py(px(10.0))
                    .bg(rgb(p.background.to_hex()))
                    .font_family(preview_mono.clone())
                    .text_size(px(12.0))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(div().text_color(rgb(p.ansi[2].to_hex())).child("➜"))
                            .child(div().text_color(rgb(p.ansi[6].to_hex())).child("~/fjord"))
                            .child(div().text_color(rgb(p.ansi[4].to_hex())).child("git:(main)"))
                            .child(
                                div()
                                    .text_color(rgb(p.foreground.to_hex()))
                                    .child("ssh prod-eu-01"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(div().text_color(rgb(p.ansi[2].to_hex())).child("✓"))
                            .child(
                                div()
                                    .text_color(rgb(p.foreground.to_hex()))
                                    .child("Authenticated via SSH Agent"),
                            )
                            .child(div().text_color(rgb(p.ansi[3].to_hex())).child("14ms")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_color(rgb(p.ansi[6].to_hex()))
                                    .child("deploy@prod-eu-01"),
                            )
                            .child(div().text_color(rgb(p.ansi[8].to_hex())).child("~"))
                            .child(div().text_color(rgb(p.foreground.to_hex())).child("$"))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(13.0))
                                    .bg(rgb(p.cursor.to_hex())),
                            ),
                    );

                let preview_tabbar = if preview_full_tabs {
                    div()
                        .w_full()
                        .h(px(32.0))
                        .bg(main_theme.chrome_bg)
                        .flex()
                        .items_stretch()
                        .child(
                            div()
                                .flex_1()
                                .h_full()
                                .bg(rgb(p.background.to_hex()))
                                .border_r_1()
                                .border_color(main_theme.chrome_border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(main_theme.text_primary)
                                        .child("fjord"),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .h_full()
                                .border_r_1()
                                .border_b_1()
                                .border_color(main_theme.chrome_border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .gap(px(5.0))
                                .child(
                                    div()
                                        .text_size(px(10.0))
                                        .text_color(main_theme.accent)
                                        .child("⇄"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(main_theme.text_secondary)
                                        .child("prod-eu-01"),
                                ),
                        )
                        .child(
                            div()
                                .flex_none()
                                .w(px(28.0))
                                .h_full()
                                .border_b_1()
                                .border_color(main_theme.chrome_border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(13.0))
                                .text_color(main_theme.text_muted)
                                .child("+"),
                        )
                } else {
                    div()
                        .w_full()
                        .h(px(34.0))
                        .px(px(10.0))
                        .bg(main_theme.chrome_bg)
                        .border_b_1()
                        .border_color(main_theme.chrome_border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .h(px(24.0))
                                        .px(px(9.0))
                                        .rounded(px(6.0))
                                        .bg(main_theme.pill_tab_active_bg())
                                        .border_1()
                                        .border_color(main_theme.pill_tab_active_border())
                                        .flex()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(main_theme.text_primary)
                                                .child("fjord"),
                                        ),
                                )
                                .child(
                                    div()
                                        .h(px(24.0))
                                        .px(px(9.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(main_theme.accent)
                                                .child("⇄"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(main_theme.text_secondary)
                                                .child("prod-eu-01"),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(main_theme.text_muted)
                                .child(format!("{active_ui_name} · {active_scheme_name}")),
                        )
                };

                let preview_body = if preview_seamless {
                    div()
                        .w_full()
                        .bg(rgb(p.background.to_hex()))
                        .child(preview_terminal_content)
                } else {
                    div()
                        .w_full()
                        .p(px(8.0))
                        .bg(main_theme.pane_canvas_bg())
                        .child(
                            div()
                                .w_full()
                                .rounded(px(8.0))
                                .overflow_hidden()
                                .border_1()
                                .border_color(main_theme.pane_border(true, true))
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .h(px(26.0))
                                        .px(px(10.0))
                                        .bg(main_theme.pane_header_bg(true))
                                        .border_b_1()
                                        .border_color(main_theme.pane_header_border(true))
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .px(px(4.0))
                                                .rounded(px(3.0))
                                                .bg(main_theme.pane_icon_bg())
                                                .border_1()
                                                .border_color(main_theme.pane_icon_border())
                                                .font_family(preview_mono.clone())
                                                .text_size(px(9.0))
                                                .text_color(main_theme.text_primary)
                                                .child(">_"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(main_theme.text_primary)
                                                .child("zsh"),
                                        )
                                        .child(
                                            div()
                                                .font_family(preview_mono)
                                                .text_size(px(10.5))
                                                .text_color(main_theme.text_muted)
                                                .child("~/Repositories/fjord"),
                                        ),
                                )
                                .child(preview_terminal_content),
                        )
                };

                let live_preview = div()
                    .w_full()
                    .rounded(px(9.0))
                    .overflow_hidden()
                    .border_1()
                    .border_color(main_theme.modal_border())
                    .flex()
                    .flex_col()
                    .child(preview_tabbar)
                    .child(preview_body);

                let layout_controls = div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child("Tabs & Split Panes"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Synced across devices"),
                            ),
                    )
                    .child({
                        let full_tabs = self.draft.full_width_tabs;
                        let t = theme.clone();
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .px(px(11.0))
                            .py(px(9.0))
                            .rounded(px(7.0))
                            .bg(t.chrome_bg)
                            .border_1()
                            .border_color(t.chrome_border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(t.text_primary)
                                            .child("Tab bar style"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_muted)
                                            .child("Stretch tabs evenly across the full titlebar or use compact rounded pills"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .id("set-tabs-full-width")
                                            .px(px(9.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .bg(if full_tabs {
                                                t.accent
                                            } else {
                                                t.tab_hover_bg
                                            })
                                            .text_color(if full_tabs {
                                                t.accent_fg
                                            } else {
                                                t.text_secondary
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    if !this.draft.full_width_tabs {
                                                        this.draft.full_width_tabs = true;
                                                        this.mark_dirty(cx);
                                                    }
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Full Width"),
                                    )
                                    .child(
                                        div()
                                            .id("set-tabs-compact-pills")
                                            .px(px(9.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .bg(if !full_tabs {
                                                t.accent
                                            } else {
                                                t.tab_hover_bg
                                            })
                                            .text_color(if !full_tabs {
                                                t.accent_fg
                                            } else {
                                                t.text_secondary
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    if this.draft.full_width_tabs {
                                                        this.draft.full_width_tabs = false;
                                                        this.mark_dirty(cx);
                                                    }
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Compact Pills"),
                                    ),
                            )
                    })
                    .child({
                        let seamless = self.draft.seamless_panes;
                        let t = theme.clone();
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .px(px(11.0))
                            .py(px(9.0))
                            .rounded(px(7.0))
                            .bg(t.chrome_bg)
                            .border_1()
                            .border_color(t.chrome_border)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(t.text_primary)
                                            .child("Split pane style"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_muted)
                                            .child("Edge-to-edge panes with 1px dividers or rounded cards with permanent headers"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .id("set-panes-seamless")
                                            .px(px(9.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .bg(if seamless {
                                                t.accent
                                            } else {
                                                t.tab_hover_bg
                                            })
                                            .text_color(if seamless {
                                                t.accent_fg
                                            } else {
                                                t.text_secondary
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    if !this.draft.seamless_panes {
                                                        this.draft.seamless_panes = true;
                                                        this.mark_dirty(cx);
                                                    }
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Seamless"),
                                    )
                                    .child(
                                        div()
                                            .id("set-panes-cards")
                                            .px(px(9.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .bg(if !seamless {
                                                t.accent
                                            } else {
                                                t.tab_hover_bg
                                            })
                                            .text_color(if !seamless {
                                                t.accent_fg
                                            } else {
                                                t.text_secondary
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    if this.draft.seamless_panes {
                                                        this.draft.seamless_panes = false;
                                                        this.mark_dirty(cx);
                                                    }
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Cards"),
                                    ),
                            )
                    });

                div()
                    .flex()
                    .flex_col()
                    .gap(px(18.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Live Preview"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Window chrome, tabs & terminal"),
                                    ),
                            )
                            .child(live_preview),
                    )
                    .child(layout_controls)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Main Window Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Default chrome, tab bar & sidebar"),
                                    ),
                            )
                            .children(ui_rows),
                    )
                    .child(
                        div()
                            .pt(px(12.0))
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(1.0))
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(theme.text_primary)
                                                    .child("Terminal Color Scheme"),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_muted)
                                                    .child("Terminal background & ANSI palette"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id("open-custom-themes-dir-btn")
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.chrome_bg)
                                                    .border_1()
                                                    .border_color(theme.tab_border)
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|_, _, _, cx| {
                                                            let dir = custom_themes_dir();
                                                            let _ = std::fs::create_dir_all(&dir);
                                                            cx.reveal_path(&dir);
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Open Folder"),
                                            )
                                            .child(
                                                div()
                                                    .id("reload-custom-themes-btn")
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.chrome_bg)
                                                    .border_1()
                                                    .border_color(theme.tab_border)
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
                                                            this.schemes =
                                                                load_all_color_schemes();
                                                            this.status_note = Some(format!(
                                                                "Loaded {} color schemes",
                                                                this.schemes.len()
                                                            ));
                                                            cx.emit(
                                                                SettingsEvent::SchemesReloaded(
                                                                    this.schemes.clone(),
                                                                ),
                                                            );
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Reload JSON"),
                                            ),
                                    ),
                            )
                            .children(scheme_rows)
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!("Custom *.json themes folder: {themes_dir}")),
                            ),
                    )
                    .into_any_element()
            }
            AppearanceTarget::Sftp => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::Sftp,
                    self.draft.sftp_theme.as_deref(),
                    cx,
                );
                let match_card = self.render_match_main_card(
                    AppearanceTarget::Sftp,
                    self.draft.sftp_theme.is_none(),
                    cx,
                );
                let sftp_preview = self.render_sftp_preview(&sftp_theme, preview_mono);

                div()
                    .flex()
                    .flex_col()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("SFTP Browser Preview"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Applied live to all open SFTP tabs"),
                                    ),
                            )
                            .child(sftp_preview),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("SFTP File Browser Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Pick Daylight or Paper for bright file lists"),
                                    ),
                            )
                            .child(match_card)
                            .children(ui_rows),
                    )
                    .into_any_element()
            }
            AppearanceTarget::Settings => {
                let ui_rows = self.render_ui_theme_grid(
                    AppearanceTarget::Settings,
                    self.draft.settings_theme.as_deref(),
                    cx,
                );
                let match_card = self.render_match_main_card(
                    AppearanceTarget::Settings,
                    self.draft.settings_theme.is_none(),
                    cx,
                );

                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_baseline()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_primary)
                                            .child("Settings & Connection Manager Theme"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child("Changes apply immediately to this view"),
                                    ),
                            )
                            .child(match_card)
                            .children(ui_rows),
                    )
                    .into_any_element()
            }
        };

        div()
            .flex()
            .flex_col()
            .gap(px(16.0))
            .pb(px(16.0))
            .child(surface_switcher)
            .child(content)
            .into_any_element()
    }

}
