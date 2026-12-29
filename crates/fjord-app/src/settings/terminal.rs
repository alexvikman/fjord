//! Terminal section: font, scrollback, cursor style, behavior, and security toggles.

use super::*;

impl SettingsModal {
    pub(super) fn render_terminal(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let font_size = self.draft.font_size;
        let line_height = self.draft.line_height.clamp(1.0, 1.8);
        let ligatures = self.draft.font_ligatures;

        let custom_font_raw = self.custom_font_buf.text();
        let active_font_name = custom_font_raw.trim();
        let preview_font: SharedString = if !active_font_name.is_empty()
            && self.all_fonts.iter().any(|f| f == active_font_name)
        {
            active_font_name.to_string().into()
        } else if let Some(first) = self.mono_fonts.first() {
            first.clone().into()
        } else {
            "Menlo".into()
        };
        let custom_font_installed = active_font_name.is_empty()
            || self.all_fonts.iter().any(|f| f == active_font_name);

        let preview_palette = self
            .schemes
            .iter()
            .find(|s| s.id == self.draft.color_scheme)
            .or_else(|| self.schemes.first())
            .map(|s| s.palette.clone())
            .unwrap_or_else(fjord_term::TerminalPalette::slate_dark);
        let preview_weight = parse_font_weight(&self.draft.font_weight);
        let preview_line_h = px((font_size * 1.2 * line_height).ceil());

        let mut font_pills = Vec::new();
        for (idx, font_name) in self.mono_fonts.iter().enumerate() {
            let selected = if active_font_name.is_empty() {
                idx == 0
            } else {
                active_font_name == font_name
            };
            let name_clone = font_name.clone();
            let t = theme.clone();
            font_pills.push(
                div()
                    .id(("set-font", idx))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.custom_font_buf.set_text(name_clone.clone());
                            this.draft.font_family = Some(name_clone.clone());
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(font_name.clone()),
            );
        }

        let size_presets: [f32; 6] = [11.0, 12.0, 13.0, 14.0, 15.0, 16.0];
        let mut size_preset_pills = Vec::new();
        for (idx, preset) in size_presets.into_iter().enumerate() {
            let selected = (font_size - preset).abs() < 0.05;
            let t = theme.clone();
            size_preset_pills.push(
                div()
                    .id(("set-size-preset", idx))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.0))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.font_size = preset;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(format!("{}", preset as u32)),
            );
        }

        let lh_presets = [(1.00f32, "Tight 1.0"), (1.25f32, "Crisp 1.25"), (1.40f32, "Relaxed 1.4")];
        let mut lh_preset_pills = Vec::new();
        for (idx, (val, label)) in lh_presets.into_iter().enumerate() {
            let selected = (line_height - val).abs() < 0.02;
            let t = theme.clone();
            lh_preset_pills.push(
                div()
                    .id(("set-lh-preset", idx))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.0))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.line_height = val;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let probe_font_id = |w: FontWeight| {
            window.text_system().resolve_font(&gpui::Font {
                family: preview_font.clone(),
                features: gpui::FontFeatures::default(),
                fallbacks: None,
                weight: w,
                style: gpui::FontStyle::Normal,
            })
        };
        let regular_font_id = probe_font_id(FontWeight::NORMAL);
        let weights = [
            ("light", "Light", FontWeight::LIGHT),
            ("normal", "Regular", FontWeight::NORMAL),
            ("medium", "Medium", FontWeight::MEDIUM),
            ("semibold", "Semibold", FontWeight::SEMIBOLD),
        ];
        let mut supported_weight_count = 0usize;
        let mut weight_pills = Vec::new();
        for (idx, (id, label, fw)) in weights.into_iter().enumerate() {
            let supported = id == "normal" || probe_font_id(fw) != regular_font_id;
            if supported {
                supported_weight_count += 1;
            }
            let selected = self.draft.font_weight == id;
            let id_str = id.to_string();
            let t = theme.clone();
            weight_pills.push(
                div()
                    .id(("set-weight", idx))
                    .px(px(11.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else if supported {
                        t.text_secondary
                    } else {
                        t.text_muted
                    })
                    .when(!supported && !selected, |el| el.opacity(0.45))
                    .when(supported, |el| {
                        el.cursor_pointer().on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.draft.font_weight = id_str.clone();
                                this.mark_dirty(cx);
                                cx.stop_propagation();
                            }),
                        )
                    })
                    .child(label),
            );
        }
        let weight_availability_note: Option<String> = if supported_weight_count <= 1 {
            Some(format!("{preview_font} only includes Regular"))
        } else if supported_weight_count < weights.len() {
            Some(format!("Limited weights in {preview_font}"))
        } else {
            None
        };

        let scrollback_presets: [(usize, &str); 4] = [
            (2_000, "2,000"),
            (10_000, "10,000"),
            (25_000, "25,000"),
            (50_000, "50,000"),
        ];
        let mut scrollback_pills = Vec::new();
        for (idx, (lines, label)) in scrollback_presets.into_iter().enumerate() {
            let selected = self.draft.scrollback_lines == lines;
            let t = theme.clone();
            scrollback_pills.push(
                div()
                    .id(("set-scrollback", idx))
                    .px(px(11.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.scrollback_lines = lines;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let cursors = [
            ("block", "Block"),
            ("beam", "Beam"),
            ("underline", "Underline"),
        ];
        let mut cursor_pills = Vec::new();
        for (idx, (id, label)) in cursors.into_iter().enumerate() {
            let selected = self.draft.cursor_style == id;
            let id_str = id.to_string();
            let t = theme.clone();
            cursor_pills.push(
                div()
                    .id(("set-cursor", idx))
                    .px(px(12.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.cursor_style = id_str.clone();
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let custom_font_input = self.render_text_input(
            "settings-custom-font-input",
            &self.custom_font_buf,
            "Type any installed system font (e.g. SF Mono, Cascadia Mono, Menlo, JetBrains Mono)",
            ActiveField::CustomFont,
            cx,
        );

        let startup_dir_input = self.render_text_input(
            "settings-startup-dir-input",
            &self.startup_dir_buf,
            "Home directory (leave empty for ~)",
            ActiveField::StartupDirectory,
            cx,
        );

        let mut shell_pills = Vec::new();
        {
            let selected = self
                .draft
                .default_shell
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty);
            let t = theme.clone();
            shell_pills.push(
                div()
                    .id("set-shell-default")
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.default_shell = None;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("System Default"),
            );
        }
        for (idx, (shell_id, shell_label)) in self.available_shells.iter().enumerate() {
            let selected = self
                .draft
                .default_shell
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(shell_id));
            let id_clone = shell_id.clone();
            let t = theme.clone();
            shell_pills.push(
                div()
                    .id(("set-shell-opt", idx))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.default_shell = Some(id_clone.clone());
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(shell_label.clone()),
            );
        }

        let contrast_presets: [(f32, &str); 4] = [
            (1.0, "Off (1.0)"),
            (3.0, "Subtle (3.0)"),
            (4.5, "AA (4.5)"),
            (7.0, "High (7.0)"),
        ];
        let mut contrast_pills = Vec::new();
        for (idx, (val, label)) in contrast_presets.into_iter().enumerate() {
            let selected = (self.draft.minimum_contrast - val).abs() < 0.15;
            let t = theme.clone();
            contrast_pills.push(
                div()
                    .id(("set-min-contrast", idx))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.chrome_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.5))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.draft.minimum_contrast = val;
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(16.0))
            // Live font & color preview card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Live Preview"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!(
                                        "{} · {:.1} px · {:.2}× line height",
                                        preview_font, font_size, line_height
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(7.0))
                            .bg(rgb(preview_palette.background.to_hex()))
                            .border_1()
                            .border_color(theme.tab_border)
                            .font_family(preview_font)
                            .font_weight(preview_weight)
                            .text_size(px(font_size))
                            .line_height(preview_line_h)
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[2].to_hex()))
                                            .child("➜"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[6].to_hex()))
                                            .child("fjord"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[4].to_hex()))
                                            .child("git:("),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[1].to_hex()))
                                            .child("main"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[4].to_hex()))
                                            .child(")"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[3].to_hex()))
                                            .child("✗"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.foreground.to_hex()))
                                            .child("cargo run -p fjord-app"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.ansi[2].to_hex()))
                                            .child("  Finished"),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(preview_palette.foreground.to_hex()))
                                            .child("`dev` profile [optimized + debuginfo] in 0.19s"),
                                    ),
                            ),
                    ),
            )
            // Monospace Font Family
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Font Family"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(if custom_font_installed {
                                        theme.status_active
                                    } else {
                                        rgb(0xe5c07b).into()
                                    })
                                    .child(if active_font_name.is_empty() {
                                        "Auto-selected"
                                    } else if custom_font_installed {
                                        "Installed"
                                    } else {
                                        "Not found (will use fallback)"
                                    }),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap(px(6.0)).children(font_pills))
                    .child(custom_font_input),
            )
            // Font Size
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Font Size (integer sizes are sharpest)"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("font-dec-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.font_size =
                                                (this.draft.font_size - 0.5).clamp(8.0, 32.0);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("−"),
                            )
                            .child(
                                div()
                                    .w(px(54.0))
                                    .flex()
                                    .justify_center()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child(format!("{font_size:.1} px")),
                            )
                            .child(
                                div()
                                    .id("font-inc-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.font_size =
                                                (this.draft.font_size + 0.5).clamp(8.0, 32.0);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+"),
                            )
                            .children(size_preset_pills),
                    ),
            )
            // Line Height
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Line Height"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("lh-dec-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let next = ((this.draft.line_height - 0.05) * 20.0)
                                                .round()
                                                / 20.0;
                                            this.draft.line_height = next.clamp(1.0, 1.8);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("−"),
                            )
                            .child(
                                div()
                                    .w(px(48.0))
                                    .flex()
                                    .justify_center()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child(format!("{line_height:.2}×")),
                            )
                            .child(
                                div()
                                    .id("lh-inc-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(5.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let next = ((this.draft.line_height + 0.05) * 20.0)
                                                .round()
                                                / 20.0;
                                            this.draft.line_height = next.clamp(1.0, 1.8);
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+"),
                            )
                            .children(lh_preset_pills),
                    ),
            )
            // Font Weight & Ligatures
            .child(
                div()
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
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Font Weight"),
                            )
                            .when_some(weight_availability_note, |row, note| {
                                row.child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child(note),
                                )
                            }),
                    )
                    .child(div().flex().gap(px(6.0)).children(weight_pills))
                    .child(
                        div()
                            .id("settings-ligatures-toggle")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .pt(px(2.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.font_ligatures = !this.draft.font_ligatures;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .border_1()
                                    .border_color(if ligatures {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .bg(if ligatures {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .text_color(theme.accent_fg)
                                    .when(ligatures, |el| el.child("✓")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Enable font ligatures (calt)"),
                            ),
                    )
                    .when(cfg!(target_os = "macos"), |el| {
                        let thin_strokes = self.draft.macos_thin_strokes;
                        #[cfg(target_os = "macos")]
                        let needs_restart = thin_strokes != crate::theme::boot_macos_thin_strokes();
                        #[cfg(not(target_os = "macos"))]
                        let needs_restart = false;
                        el.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .id("settings-thin-strokes-toggle")
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .pt(px(2.0))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.draft.macos_thin_strokes =
                                                    !this.draft.macos_thin_strokes;
                                                this.mark_dirty(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .w(px(14.0))
                                                .h(px(14.0))
                                                .rounded(px(3.5))
                                                .border_1()
                                                .border_color(if thin_strokes {
                                                    theme.accent
                                                } else {
                                                    theme.tab_border
                                                })
                                                .bg(if thin_strokes {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(10.0))
                                                .text_color(theme.accent_fg)
                                                .when(thin_strokes, |c| c.child("✓")),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_secondary)
                                                .child("Thin strokes on macOS (disable font smoothing)"),
                                        ),
                                )
                                .child(
                                    div()
                                        .pl(px(22.0))
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child("Best on Retina displays. Affects UI and terminal text; can look thin on standard (1x) monitors."),
                                )
                                .when(needs_restart, |col| {
                                    col.child(
                                        div()
                                            .pl(px(22.0))
                                            .text_size(px(10.5))
                                            .text_color(theme.accent)
                                            .child("Restart Fjord to apply font smoothing change."),
                                    )
                                }),
                        )
                    }),
            )
            // Cursor Style & Blink
            .child({
                let cursor_blink = self.draft.cursor_blink;
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Cursor Style"),
                    )
                    .child(div().flex().gap(px(8.0)).children(cursor_pills))
                    .child(
                        div()
                            .id("settings-cursor-blink-toggle")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .pt(px(2.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.draft.cursor_blink = !this.draft.cursor_blink;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .border_1()
                                    .border_color(if cursor_blink {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .bg(if cursor_blink {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .text_color(theme.accent_fg)
                                    .when(cursor_blink, |el| el.child("✓")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Blink cursor while focused (pauses while typing)"),
                            ),
                    )
            })
            // Default Shell & Startup Directory (Per OS)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Default Shell"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!("Per OS ({}) · applies to new tabs", current_os_id())),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap(px(6.0)).children(shell_pills)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Default Startup Directory"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Used when starting a new session without an inherited CWD"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(div().flex_1().min_w_0().child(startup_dir_input))
                            .child(
                                div()
                                    .id("settings-browse-startup-dir")
                                    .flex_none()
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.browse_startup_directory(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Browse…"),
                            ),
                    ),
            )
            // Minimum Text Contrast (WCAG)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Minimum Text Contrast"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Rescues dark-on-dark ANSI text while preserving color hues"),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap(px(6.0)).children(contrast_pills)),
            )
            // Scrollback History
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Scrollback History (lines per pane)"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Lower values save RAM with many split panes"),
                            ),
                    )
                    .child(div().flex().gap(px(8.0)).children(scrollback_pills)),
            )
            // Restore open tabs, split layouts, and working directories on startup
            .child({
                let restore_session = self.draft.restore_session_on_startup;
                div()
                    .id("settings-restore-session-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.restore_session_on_startup =
                                !this.draft.restore_session_on_startup;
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
                                    .child("Restore windows, tabs, and split layouts on startup"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Reopen local tabs, custom names, split panes, and directories (window size, position, and monitor are always saved)"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if restore_session {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if restore_session {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if restore_session { "On" } else { "Off" }),
                    )
            })
            // Open new tabs & split panes in the active terminal's working directory
            .child({
                let inherit_cwd = self.draft.open_new_tab_in_cwd;
                div()
                    .id("settings-open-in-cwd-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.open_new_tab_in_cwd = !this.draft.open_new_tab_in_cwd;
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
                                    .child("Open new tabs in current directory"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Inherit the active terminal's working directory for new tabs and splits"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if inherit_cwd {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if inherit_cwd {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if inherit_cwd { "On" } else { "Off" }),
                    )
            })
            // Highlight inactive tabs when new output or finished commands arrive
            .child({
                let highlight_activity = self.draft.highlight_tab_activity;
                div()
                    .id("settings-tab-activity-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.highlight_tab_activity =
                                !this.draft.highlight_tab_activity;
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
                                    .child("Highlight background tab activity"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Show a badge when inactive tabs receive new output or finish a command"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if highlight_activity {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if highlight_activity {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if highlight_activity { "On" } else { "Off" }),
                    )
            })
            // Dim inactive split panes (opt-in, Off by default)
            .child({
                let dim_inactive = self.draft.dim_inactive_panes;
                div()
                    .id("settings-dim-inactive-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.dim_inactive_panes = !this.draft.dim_inactive_panes;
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
                                    .child("Dim inactive split panes"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Subtly fade unfocused panes when a tab has multiple splits"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if dim_inactive {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if dim_inactive {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if dim_inactive { "On" } else { "Off" }),
                    )
            })
            // Highlight color-tagged SSH host panes
            .child({
                let highlight_ssh = self.draft.highlight_colored_ssh_panes;
                div()
                    .id("settings-highlight-ssh-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.highlight_colored_ssh_panes =
                                !this.draft.highlight_colored_ssh_panes;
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
                                    .child("Highlight color-tagged SSH panes"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Tint pane borders & headers and show environment badges (PROD, STAGING) for color-tagged hosts"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if highlight_ssh {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if highlight_ssh {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if highlight_ssh { "On" } else { "Off" }),
                    )
            })
            // Double-click word selection mode
            .child({
                let word_modes = [
                    ("smart", "Smart (-_./~:@)"),
                    ("standard", "Standard"),
                ];
                let mut pills = Vec::new();
                for (idx, (id, label)) in word_modes.into_iter().enumerate() {
                    let selected = self.draft.word_selection_mode == id;
                    let id_str = id.to_string();
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-word-select", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.word_selection_mode = id_str.clone();
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Double-click word selection"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Smart selects full paths, hostnames, and user@host tokens on double-click"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Terminal Bell & Notifications
            .child({
                let bell_modes = [
                    ("visual", "Visual Flash"),
                    ("sound", "Sound"),
                    ("silent", "Silent"),
                ];
                let mut pills = Vec::new();
                for (idx, (id, label)) in bell_modes.into_iter().enumerate() {
                    let selected = self.draft.bell_mode == id;
                    let id_str = id.to_string();
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-bell-mode", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.bell_mode = id_str.clone();
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Terminal bell"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("How Fjord responds when a shell or program emits BEL (0x07)"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            .child({
                let desktop_notes = self.draft.desktop_notifications;
                div()
                    .id("settings-desktop-notifications-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.desktop_notifications =
                                !this.draft.desktop_notifications;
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
                                    .child("Desktop notifications when unfocused"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Send OS notifications for terminal alerts, bells, and completed long commands while Fjord is in the background"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if desktop_notes {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if desktop_notes {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if desktop_notes { "On" } else { "Off" }),
                    )
            })
            .child({
                let thresholds: [(u16, &str); 5] = [
                    (0, "Off"),
                    (5, "5s"),
                    (10, "10s"),
                    (30, "30s"),
                    (60, "60s"),
                ];
                let mut pills = Vec::new();
                for (idx, (secs, label)) in thresholds.into_iter().enumerate() {
                    let selected = self.draft.notify_command_min_secs == secs;
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-notify-cmd-secs", idx))
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.notify_command_min_secs = secs;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Notify after long commands"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Send a background notification when a command runs at least this long"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Confirm before closing active sessions (Off / Smart / Always)
            .child({
                let quit_modes = [
                    ("off", "Off", false, false),
                    ("smart", "Active & SSH", true, false),
                    ("always", "Always", true, true),
                ];
                let mut pills = Vec::new();
                for (idx, (_id, label, enabled, always)) in quit_modes.into_iter().enumerate() {
                    let selected = self.draft.confirm_before_quit == enabled
                        && (!enabled || self.draft.confirm_quit_always == always);
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-confirm-quit", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.confirm_before_quit = enabled;
                                    this.draft.confirm_quit_always = always;
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Confirm before quitting"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Smart mode skips prompts for idle local shells while protecting running commands and SSH"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Option / Alt key behavior (Smart / Always Meta / OS Characters)
            .child({
                let alt_modes = [
                    ("smart", "Smart"),
                    ("always", "Always Meta"),
                    ("never", "OS Chars"),
                ];
                let mut pills = Vec::new();
                for (idx, (id, label)) in alt_modes.into_iter().enumerate() {
                    let selected = self.draft.option_as_alt == id;
                    let id_str = id.to_string();
                    let t = theme.clone();
                    pills.push(
                        div()
                            .id(("set-option-as-alt", idx))
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(if selected {
                                t.button_hover_bg
                            } else {
                                t.chrome_bg
                            })
                            .border_1()
                            .border_color(if selected { t.accent } else { t.tab_border })
                            .text_size(px(11.0))
                            .text_color(if selected {
                                t.text_primary
                            } else {
                                t.text_secondary
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.draft.option_as_alt = id_str.clone();
                                    this.mark_dirty(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(label),
                    );
                }
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Option / Alt key behavior"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Smart keeps international symbols (@, {, }, |, ~) while sending Meta for other keys"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(5.0)).children(pills))
            })
            // Copy on Select
            .child({
                let copy_on_select = self.draft.copy_on_select;
                div()
                    .id("settings-copy-on-select-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.copy_on_select = !this.draft.copy_on_select;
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
                                    .child("Copy selection to clipboard automatically"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Copy highlighted terminal text as soon as you release the mouse button"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if copy_on_select {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if copy_on_select {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if copy_on_select { "On" } else { "Off" }),
                    )
            })
            // Right-click smart copy/paste
            .child({
                let right_click_cp = self.draft.right_click_copy_paste;
                div()
                    .id("settings-right-click-copy-paste-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.right_click_copy_paste = !this.draft.right_click_copy_paste;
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
                                    .child("Right-click to copy / paste"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Right-click copies selection or pastes directly (hold Shift+Right-click for context menu)"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if right_click_cp {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if right_click_cp {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if right_click_cp { "On" } else { "Off" }),
                    )
            })
            // Confirm before pasting multiline text / control chars
            .child({
                let confirm_paste = self.draft.confirm_multiline_paste;
                div()
                    .id("settings-confirm-paste-toggle")
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .cursor_pointer()
                    .hover(|h| h.border_color(theme.accent))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.confirm_multiline_paste =
                                !this.draft.confirm_multiline_paste;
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
                                    .child("Warn on multiline paste"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Show a preview before pasting newlines or control chars (pastejacking protection)"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(if confirm_paste {
                                theme.accent
                            } else {
                                theme.tab_hover_bg
                            })
                            .text_size(px(11.0))
                            .text_color(if confirm_paste {
                                theme.accent_fg
                            } else {
                                theme.text_secondary
                            })
                            .child(if confirm_paste { "On" } else { "Off" }),
                    )
            })
            // Output Triggers (Regex Watchers)
            .child(self.render_triggers_card(cx))
            // Windows File Explorer context menu ("Open in Fjord")
            .when(cfg!(target_os = "windows"), |el| {
                let ctx_menu_on = self.windows_context_menu_enabled;
                el.child(
                    div()
                        .id("settings-win-context-menu-toggle")
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(px(6.0))
                        .bg(theme.chrome_bg)
                        .border_1()
                        .border_color(theme.chrome_border)
                        .cursor_pointer()
                        .hover(|h| h.border_color(theme.accent))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                let target = !this.windows_context_menu_enabled;
                                match crate::windows_shell::set_explorer_context_menu_enabled(target) {
                                    Ok(()) => {
                                        this.windows_context_menu_enabled =
                                            crate::windows_shell::explorer_context_menu_enabled();
                                        this.status_note = Some(if this.windows_context_menu_enabled {
                                            "Enabled 'Open in Fjord' in File Explorer context menu"
                                                .to_string()
                                        } else {
                                            "Disabled 'Open in Fjord' in File Explorer context menu"
                                                .to_string()
                                        });
                                    }
                                    Err(err) => {
                                        this.status_note = Some(format!(
                                            "Failed to update File Explorer context menu: {err}"
                                        ));
                                    }
                                }
                                cx.notify();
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
                                        .child("Show 'Open in Fjord' in File Explorer"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child("Right-click folders, drives, or folder backgrounds to open a new Fjord tab there (no admin prompt required)"),
                                ),
                        )
                        .child(
                            div()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(if ctx_menu_on {
                                    theme.accent
                                } else {
                                    theme.tab_hover_bg
                                })
                                .text_size(px(11.0))
                                .text_color(if ctx_menu_on {
                                    theme.accent_fg
                                } else {
                                    theme.text_secondary
                                })
                                .child(if ctx_menu_on { "On" } else { "Off" }),
                        ),
                )
            })
            // macOS Secure Keyboard Entry
            .when(cfg!(target_os = "macos"), |el| {
                let secure_kb = self.draft.secure_keyboard_entry;
                el.child(
                    div()
                        .id("settings-secure-kb-toggle")
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(px(6.0))
                        .bg(theme.chrome_bg)
                        .border_1()
                        .border_color(theme.chrome_border)
                        .cursor_pointer()
                        .hover(|h| h.border_color(theme.accent))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.draft.secure_keyboard_entry =
                                    !this.draft.secure_keyboard_entry;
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
                                        .child("Secure Keyboard Entry (macOS)"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child("Block other non-root apps from observing keystrokes while Fjord is focused"),
                                ),
                        )
                        .child(
                            div()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(if secure_kb {
                                    theme.accent
                                } else {
                                    theme.tab_hover_bg
                                })
                                .text_size(px(11.0))
                                .text_color(if secure_kb {
                                    theme.accent_fg
                                } else {
                                    theme.text_secondary
                                })
                                .child(if secure_kb { "On" } else { "Off" }),
                        ),
                )
            })
            .into_any_element()
    }

    fn render_triggers_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let trigger_name_input = self.render_text_input(
            "settings-trigger-name-input",
            &self.trigger_name_buf,
            "Label (e.g. Prod Errors)",
            ActiveField::TriggerName,
            cx,
        );
        let trigger_pattern_input = self.render_text_input(
            "settings-trigger-pattern-input",
            &self.trigger_pattern_buf,
            r"Regex (e.g. FATAL|OOMKilled|panic:)",
            ActiveField::TriggerPattern,
            cx,
        );

        let mut action_pills = Vec::new();
        for (idx, (id, label)) in [
            ("highlight", "Highlight"),
            ("notify", "Notify"),
            ("bell", "Bell"),
        ]
        .into_iter()
        .enumerate()
        {
            let selected = self.trigger_action_draft == id;
            let id_str = id.to_string();
            let t = theme.clone();
            action_pills.push(
                div()
                    .id(("set-trig-act", idx))
                    .px(px(9.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if selected {
                        t.button_hover_bg
                    } else {
                        t.tab_active_bg
                    })
                    .border_1()
                    .border_color(if selected { t.accent } else { t.tab_border })
                    .text_size(px(11.0))
                    .text_color(if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.trigger_action_draft = id_str.clone();
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(label),
            );
        }

        let mut color_dots = Vec::new();
        if self.trigger_action_draft == "highlight" {
            for (idx, &(cid, _label, hex)) in HOST_COLOR_PRESETS.iter().enumerate() {
                let selected = self.trigger_color_draft == cid;
                let cid_str = cid.to_string();
                let t = theme.clone();
                color_dots.push(
                    div()
                        .id(("set-trig-col", idx))
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded_full()
                        .bg(rgb(hex))
                        .border_2()
                        .border_color(if selected {
                            t.text_primary
                        } else {
                            gpui::transparent_black()
                        })
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.trigger_color_draft = cid_str.clone();
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ),
                );
            }
        }

        let mut rows = Vec::new();
        for (idx, trig) in self.draft.output_triggers.iter().enumerate() {
            let t = theme.clone();
            let enabled = trig.enabled;
            let action_label = match trig.action.as_str() {
                "notify" => "Notify",
                "bell" => "Bell",
                _ => "Highlight",
            };
            let color_hex = if trig.action == "highlight" {
                host_color_hex(trig.color.as_deref()).or(Some(0xe06c75))
            } else {
                None
            };
            rows.push(
                div()
                    .id(("set-trig-row", idx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(px(5.0))
                    .bg(t.tab_active_bg)
                    .border_1()
                    .border_color(t.chrome_border)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .when_some(color_hex, |r, hex| {
                                r.child(div().flex_none().w(px(8.0)).h(px(8.0)).rounded_full().bg(rgb(hex)))
                            })
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(11.5))
                                    .text_color(if enabled {
                                        t.text_primary
                                    } else {
                                        t.text_muted
                                    })
                                    .child(trig.name.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(t.chrome_bg)
                                    .text_size(px(10.5))
                                    .text_color(t.text_secondary)
                                    .child(trig.pattern.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .px(px(6.0))
                                    .py(px(1.5))
                                    .rounded(px(4.0))
                                    .bg(t.chrome_bg)
                                    .text_size(px(10.0))
                                    .text_color(t.text_muted)
                                    .child(action_label),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .id(("set-trig-toggle", idx))
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(if enabled { t.accent } else { t.tab_hover_bg })
                                    .text_size(px(10.5))
                                    .text_color(if enabled {
                                        t.accent_fg
                                    } else {
                                        t.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(item) =
                                                this.draft.output_triggers.get_mut(idx)
                                            {
                                                item.enabled = !item.enabled;
                                                this.mark_dirty(cx);
                                            }
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if enabled { "On" } else { "Off" }),
                            )
                            .child(
                                div()
                                    .id(("set-trig-del", idx))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(11.5))
                                    .text_color(t.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(t.button_hover_bg).text_color(t.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if idx < this.draft.output_triggers.len() {
                                                this.draft.output_triggers.remove(idx);
                                                this.mark_dirty(cx);
                                            }
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    ),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .p(px(10.0))
            .rounded(px(6.0))
            .bg(theme.chrome_bg)
            .border_1()
            .border_color(theme.chrome_border)
            .child(
                div()
                    .flex()
                    .items_baseline()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child("Output Triggers (Regex Watchers)"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child("Highlight critical errors or fire alerts when live local/SSH output matches a regex"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .id("set-trig-preset-err")
                                    .px(px(7.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(theme.tab_active_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg).text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.output_triggers.push(OutputTriggerConfig {
                                                name: "Errors".to_string(),
                                                pattern: r"(?i)\b(FATAL|OOMKilled|PANIC)\b"
                                                    .to_string(),
                                                action: "highlight".to_string(),
                                                color: Some("red".to_string()),
                                                enabled: true,
                                            });
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+ Error Highlight"),
                            )
                            .child(
                                div()
                                    .id("set-trig-preset-deploy")
                                    .px(px(7.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(theme.tab_active_bg)
                                    .border_1()
                                    .border_color(theme.tab_border)
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg).text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.draft.output_triggers.push(OutputTriggerConfig {
                                                name: "Deploy Done".to_string(),
                                                pattern: r"(?i)(deploy(ment)? complete|build succeeded)"
                                                    .to_string(),
                                                action: "notify".to_string(),
                                                color: None,
                                                enabled: true,
                                            });
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+ Deploy Alert"),
                            ),
                    ),
            )
            .when(!rows.is_empty(), |el| {
                el.child(div().flex().flex_col().gap(px(5.0)).children(rows))
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .pt(px(2.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(div().w(px(150.0)).flex_none().child(trigger_name_input))
                            .child(div().flex_1().min_w_0().child(trigger_pattern_input)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(div().flex().items_center().gap(px(5.0)).children(action_pills))
                                    .when(!color_dots.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(5.0))
                                                .children(color_dots),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id("set-trig-add")
                                    .px(px(10.0))
                                    .py(px(4.5))
                                    .rounded(px(5.0))
                                    .bg(theme.accent)
                                    .text_size(px(11.0))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.add_draft_trigger(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("+ Add Trigger"),
                            ),
                    )
                    .when_some(self.trigger_error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(10.5))
                                .text_color(rgb(0xe06c75))
                                .child(err),
                        )
                    }),
            )
            .into_any_element()
    }
}
