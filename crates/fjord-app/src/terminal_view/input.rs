//! Terminal keyboard, mouse selection/reporting, scroll, drag-and-drop, clipboard, and search handlers.

use super::*;

/// Decide whether an empty `Copy` action (no active selection) should propagate back to
/// `on_key_down` so the underlying keystroke reaches the terminal.
///
/// On Windows, `Copy` is bound to `Ctrl+C` (plus `Ctrl+Shift+C` / `Ctrl+Insert`): when nothing is
/// selected, plain `Ctrl+C` must fall through to send `SIGINT` (`0x03`), whereas `Ctrl+Shift+C`
/// stays consumed so an accidental shifted copy with no selection never interrupts a process.
pub(super) fn should_propagate_empty_copy(is_windows: bool, mods: gpui::Modifiers) -> bool {
    is_windows && !mods.shift
}

impl TerminalView {
    /// Open and focus the inline scrollback search bar (`Cmd+F` / `Ctrl+Shift+F`), pre-filling
    /// from any single-line terminal selection.
    pub fn open_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = true;
        self.context_menu = None;
        if let Some(selected) = self.terminal.selection_text() {
            let trimmed = selected.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') && trimmed.chars().count() <= 200 {
                self.search_query.set_text(trimmed.to_string());
                self.search_query.select_all();
            }
        }
        self.search_focus_handle.focus(window, cx);
        if !self.search_query.is_empty() {
            self.run_search(true);
        }
        cx.notify();
    }

    pub(super) fn close_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = false;
        self.search_matches.clear();
        self.search_error = None;
        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(true);
        cx.notify();
    }

    pub(super) fn run_search(&mut self, jump_to_latest: bool) {
        if self.search_query.is_empty() {
            self.search_matches.clear();
            self.search_active_idx = 0;
            self.search_error = None;
            return;
        }
        let query = self.search_query.text();
        match self.terminal.search(
            &query,
            self.search_case_sensitive,
            self.search_regex,
        ) {
            Ok(matches) => {
                self.search_error = None;
                self.search_matches = matches;
                if self.search_matches.is_empty() {
                    self.search_active_idx = 0;
                } else {
                    if jump_to_latest || self.search_active_idx >= self.search_matches.len() {
                        // Start at the most recent (bottom-most) match.
                        self.search_active_idx = self.search_matches.len() - 1;
                    }
                    let line = self.search_matches[self.search_active_idx].line;
                    self.terminal.scroll_to_line(line);
                }
            }
            Err(err) => {
                self.search_matches.clear();
                self.search_active_idx = 0;
                self.search_error = Some(err);
            }
        }
    }

    pub(super) fn step_search(&mut self, forward: bool, cx: &mut Context<Self>) {
        if self.search_matches.is_empty() {
            self.run_search(true);
            cx.notify();
            return;
        }
        let len = self.search_matches.len();
        self.search_active_idx = if forward {
            (self.search_active_idx + 1) % len
        } else if self.search_active_idx == 0 {
            len - 1
        } else {
            self.search_active_idx - 1
        };
        let line = self.search_matches[self.search_active_idx].line;
        self.terminal.scroll_to_line(line);
        cx.notify();
    }

    pub(super) fn on_search_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        match key {
            "escape" => {
                self.close_search(window, cx);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                // Enter steps down (next match), Shift+Enter steps up (previous match).
                self.step_search(!mods.shift, cx);
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if mods.control && !mods.alt && !mods.platform && key == "u" {
            self.search_query.clear();
            self.run_search(true);
            cx.notify();
            cx.stop_propagation();
            return;
        }

        let outcome = self.search_query.handle_key_down(event, false, cx);
        if outcome.handled {
            if outcome.text_changed {
                self.run_search(true);
            }
            cx.notify();
            cx.stop_propagation();
        }
    }

    pub(super) fn on_search_copy(
        &mut self,
        _: &Copy,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.search_query.copy_selection(false, cx);
    }

    pub(super) fn on_search_paste(
        &mut self,
        _: &Paste,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.search_query.paste_from_clipboard(false, cx) {
            self.run_search(true);
            cx.notify();
        }
    }

    pub(super) fn render_search_bar(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = self.theme.clone();
        let search_focused = window.is_window_active() && self.search_focus_handle.is_focused(window);
        let query_empty = self.search_query.is_empty();
        let count_text: SharedString = if self.search_error.is_some() {
            "Invalid regex".into()
        } else if query_empty {
            "".into()
        } else if self.search_matches.is_empty() {
            "0 / 0".into()
        } else {
            format!("{} / {}", self.search_active_idx + 1, self.search_matches.len()).into()
        };
        let case_on = self.search_case_sensitive;
        let regex_on = self.search_regex;
        let search_weak = cx.entity().downgrade();

        div()
            .id(("term-search-bar", self.id.as_u128() as usize))
            .occlude()
            .track_focus(&self.search_focus_handle)
            .on_action(cx.listener(Self::on_search_copy))
            .on_action(cx.listener(Self::on_search_paste))
            .on_key_down(cx.listener(Self::on_search_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.search_focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
            .absolute()
            .top(px(10.0))
            .right(px(20.0))
            .w(px(360.0))
            .px(px(8.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .bg(theme.tab_active_bg)
            .border_1()
            .border_color(if self.search_error.is_some() {
                rgb(0xe06c75).into()
            } else if search_focused {
                theme.accent
            } else {
                theme.tab_border
            })
            .flex()
            .items_center()
            .gap(px(5.0))
            .cursor_default()
            // Search input field
            .child(div().flex_1().min_w_0().child(render_text_field(
                ("term-search-input", self.id.as_u128() as usize),
                &self.search_query,
                "Find in scrollback…",
                search_focused,
                TextFieldStyle {
                    font_family: self.font_config.family.clone(),
                    font_size: px(12.0),
                    height: px(24.0),
                    padding_x: px(7.0),
                    radius: px(5.0),
                    bg: theme.chrome_bg,
                    border: theme.tab_border,
                    focused_border: theme.tab_border,
                    text_color: theme.text_primary,
                    placeholder_color: theme.text_muted,
                    caret_color: theme.accent,
                    selection_bg: theme.accent.opacity(0.32),
                    masked: false,
                },
                move |window, cx| {
                    if let Some(entity) = search_weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.search_focus_handle.focus(window, cx);
                            cx.notify();
                        });
                    }
                },
            )))
            // Match count
            .when(!count_text.is_empty(), |el| {
                el.child(
                    div()
                        .flex_none()
                        .text_size(px(10.5))
                        .text_color(if self.search_error.is_some() {
                            rgb(0xe06c75).into()
                        } else {
                            theme.text_muted
                        })
                        .child(count_text),
                )
            })
            // Case-sensitive toggle (Aa)
            .child(
                div()
                    .id(("search-case", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if case_on {
                        theme.accent
                    } else {
                        theme.chrome_bg
                    })
                    .border_1()
                    .border_color(if case_on {
                        theme.accent
                    } else {
                        theme.tab_border
                    })
                    .text_size(px(10.5))
                    .text_color(if case_on {
                        theme.accent_fg
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.search_case_sensitive = !this.search_case_sensitive;
                            this.run_search(true);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child("Aa"),
            )
            // Regex toggle (.*)
            .child(
                div()
                    .id(("search-regex", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if regex_on {
                        theme.accent
                    } else {
                        theme.chrome_bg
                    })
                    .border_1()
                    .border_color(if regex_on {
                        theme.accent
                    } else {
                        theme.tab_border
                    })
                    .text_size(px(10.5))
                    .text_color(if regex_on {
                        theme.accent_fg
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.search_regex = !this.search_regex;
                            this.run_search(true);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(".*"),
            )
            // Previous match (↑)
            .child(
                div()
                    .id(("search-prev", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.step_search(false, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("↑"),
            )
            // Next match (↓)
            .child(
                div()
                    .id(("search-next", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.step_search(true, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("↓"),
            )
            // Close (×)
            .child(
                div()
                    .id(("search-close", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.close_search(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("×"),
            )
    }

    pub(super) fn pixel_to_cell(&self, position: Point<Pixels>) -> (usize, usize, CellSide) {
        let cell_w = f32::from(self.cell_width).max(1.0);
        let cell_h = f32::from(self.line_height).max(1.0);
        let term_size = self.terminal.size();
        let max_col = usize::from(term_size.cols).saturating_sub(1);
        let max_row = usize::from(term_size.rows).saturating_sub(1);

        let raw_rel_x = f32::from(position.x) - f32::from(self.grid_origin.x);
        let raw_rel_y = f32::from(position.y) - f32::from(self.grid_origin.y);
        let rel_x = raw_rel_x.max(0.0);
        let rel_y = raw_rel_y.max(0.0);

        let raw_col = (rel_x / cell_w).floor() as usize;
        let col = raw_col.min(max_col);
        let row = ((rel_y / cell_h).floor() as usize).min(max_row);
        let side = if raw_rel_x < 0.0 {
            CellSide::Left
        } else if raw_col > max_col {
            CellSide::Right
        } else {
            let frac_x = (rel_x / cell_w) - col as f32;
            if frac_x < 0.5 {
                CellSide::Left
            } else {
                CellSide::Right
            }
        };

        (col, row, side)
    }

    pub(super) fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.context_menu.is_some() {
            if event.keystroke.key == "escape" {
                self.context_menu = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            self.context_menu = None;
        }

        // On Windows, unmodified Escape clears an active selection without forwarding ESC to the shell.
        if cfg!(target_os = "windows")
            && event.keystroke.key == "escape"
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.shift
            && !event.keystroke.modifiers.platform
            && self.terminal.selection_text().is_some()
        {
            self.terminal.clear_selection();
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if self.exited.is_some()
            || !matches!(self.ssh_reconnect, SshReconnectState::Idle)
        {
            if cfg!(target_os = "windows")
                && event.keystroke.modifiers.alt
                && !event.keystroke.modifiers.control
                && !event.keystroke.modifiers.shift
                && event.keystroke.key.eq_ignore_ascii_case("f4")
            {
                return;
            }
            if self.kind == SessionKind::Ssh {
                if !event.keystroke.modifiers.platform
                    && !event.keystroke.modifiers.control
                    && (event.keystroke.key == "enter"
                        || event.keystroke.key.eq_ignore_ascii_case("r"))
                {
                    self.trigger_manual_reconnect(cx);
                } else if event.keystroke.key == "escape" {
                    match &mut self.ssh_reconnect {
                        SshReconnectState::Countdown { .. } => {
                            self.cancel_auto_reconnect(cx);
                        }
                        SshReconnectState::Failed {
                            dismissed_to_scrollback,
                            ..
                        } if self.ever_connected && !*dismissed_to_scrollback => {
                            *dismissed_to_scrollback = true;
                            cx.notify();
                        }
                        SshReconnectState::Reconnecting { .. } => {}
                        _ => cx.emit(TerminalViewEvent::RequestClose),
                    }
                }
            } else if event.keystroke.key == "enter" || event.keystroke.key == "escape" {
                cx.emit(TerminalViewEvent::RequestClose);
            }
            cx.stop_propagation();
            return;
        }

        // While an IME / dead-key composition is active, let the OS input handler process the
        // keystroke (unless it's a platform shortcut like Cmd+Q/Cmd+W).
        if self
            .ime_marked_text
            .as_deref()
            .is_some_and(|s| !s.is_empty())
            && !event.keystroke.modifiers.platform
        {
            return;
        }
        self.ime_marked_text = None;
        self.ime_selected_range = None;

        let modifiers = KeyModifiers {
            shift: event.keystroke.modifiers.shift,
            control: event.keystroke.modifiers.control,
            alt: event.keystroke.modifiers.alt,
            platform: event.keystroke.modifiers.platform,
        };

        let mode = self.terminal.mode();
        let modify_other_keys = self.terminal.modify_other_keys();
        let bypass_os_input = modify_other_keys >= 2
            && (modifiers.control
                || modifiers.alt
                || (modifiers.shift && event.keystroke.key == "space"));
        // Let the OS text input handler (`NSTextInputContext` / `TranslateMessage` / IME)
        // process ordinary printable text and dead-key combinations (such as `~` + Space -> `~`
        // or `~` + `a` -> `ã` on Nordic/European layouts) and deliver committed UTF-8 via
        // `EntityInputHandler::replace_text_in_range`.
        if !bypass_os_input
            && should_defer_to_os_text_input(
                &event.keystroke.key,
                event.keystroke.key_char.as_deref(),
                modifiers,
                mode,
                self.option_as_alt,
            )
        {
            return;
        }
        let opts = KeyEncodeOptions {
            option_as_alt: self.option_as_alt,
            event_kind: if event.is_held {
                KeyEventKind::Repeat
            } else {
                KeyEventKind::Press
            },
            modify_other_keys,
        };
        if let Some(bytes) = encode_key_event(
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modifiers,
            mode,
            opts,
        ) {
            self.reset_cursor_blink();
            self.terminal.write_bytes(&bytes);
            if self.broadcast_enabled {
                cx.emit(TerminalViewEvent::BroadcastBytes(bytes));
            }
            cx.stop_propagation();
        }
    }

    pub(super) fn on_key_up(&mut self, event: &KeyUpEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.exited.is_some()
            || !matches!(self.ssh_reconnect, SshReconnectState::Idle)
            || self
                .ime_marked_text
                .as_deref()
                .is_some_and(|s| !s.is_empty())
        {
            return;
        }
        let mode = self.terminal.mode();
        if !mode.contains(TermMode::REPORT_EVENT_TYPES) {
            return;
        }
        let modifiers = KeyModifiers {
            shift: event.keystroke.modifiers.shift,
            control: event.keystroke.modifiers.control,
            alt: event.keystroke.modifiers.alt,
            platform: event.keystroke.modifiers.platform,
        };
        let opts = KeyEncodeOptions {
            option_as_alt: self.option_as_alt,
            event_kind: KeyEventKind::Release,
            modify_other_keys: self.terminal.modify_other_keys(),
        };
        if let Some(bytes) = encode_key_event(
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modifiers,
            mode,
            opts,
        ) {
            self.terminal.write_bytes(&bytes);
            if self.broadcast_enabled {
                cx.emit(TerminalViewEvent::BroadcastBytes(bytes));
            }
            cx.stop_propagation();
        }
    }

    pub(super) fn gpui_modifiers_to_term(mods: gpui::Modifiers) -> KeyModifiers {
        KeyModifiers {
            shift: mods.shift,
            control: mods.control,
            alt: mods.alt,
            platform: mods.platform,
        }
    }

    fn current_scrollbar_metrics(&self) -> Option<ScrollbarMetrics> {
        let view_h = f32::from(self.view_size.height);
        let rows = usize::from(self.terminal.size().rows);
        compute_scrollbar_metrics(view_h, rows, self.history_size, self.display_offset)
    }

    fn is_in_scrollbar_hit_zone(&self, position: Point<Pixels>) -> bool {
        let view_w = f32::from(self.view_size.width);
        if view_w <= SCROLLBAR_HIT_WIDTH {
            return false;
        }
        let local_x = f32::from(position.x) - f32::from(self.view_origin.x);
        local_x >= view_w - SCROLLBAR_HIT_WIDTH && local_x <= view_w
    }

    pub(super) fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = window.is_window_active();
        self.terminal.set_focused(self.is_focused);
        self.ime_marked_text = None;
        self.ime_selected_range = None;
        self.context_menu = None;
        cx.emit(TerminalViewEvent::Focused);

        if event.button != MouseButton::Left {
            return;
        }

        // Intercept clicks on the vertical scrollbar track/thumb before selection or TUI mouse events.
        if self.is_in_scrollbar_hit_zone(event.position)
            && let Some(metrics) = self.current_scrollbar_metrics()
        {
            let local_y = f32::from(event.position.y) - f32::from(self.view_origin.y);
            let on_thumb =
                local_y >= metrics.thumb_top && local_y <= metrics.thumb_top + metrics.thumb_h;
            let grab_offset = if on_thumb {
                local_y - metrics.thumb_top
            } else {
                let target_top = local_y - metrics.thumb_h * 0.5;
                let offset =
                    scrollbar_offset_for_thumb_top(metrics, target_top, self.history_size);
                self.display_offset = offset;
                self.terminal.scroll_to_display_offset(offset);
                metrics.thumb_h * 0.5
            };
            self.scrollbar_dragging = Some(grab_offset);
            self.scrollbar_hovered = true;
            cx.notify();
            cx.stop_propagation();
            return;
        }

        let (col, row, side) = self.pixel_to_cell(event.position);
        let link_mod = (cfg!(target_os = "macos") && event.modifiers.platform)
            || (!cfg!(target_os = "macos") && event.modifiers.control);
        if link_mod && let Some(url_match) = self.terminal.url_at_viewport(col, row) {
            self.hovered_url = None;
            if let Some(reason) = suspicious_url_reason(&url_match) {
                let target_url = url_match.url.clone();
                let safe_display_url = fjord_ssh::sanitize_terminal_text(&target_url);
                let detail = format!("{reason}\n\nDestination:\n{safe_display_url}");
                let prompt = window.prompt(
                    PromptLevel::Warning,
                    "Open suspicious link?",
                    Some(&detail),
                    &[PromptButton::ok("Open Anyway"), PromptButton::cancel("Cancel")],
                    cx,
                );
                cx.spawn_in(window, async move |_weak, cx| {
                    if matches!(prompt.await, Ok(0)) {
                        let _ = cx.update(|_window, cx| cx.open_url(&target_url));
                    }
                })
                .detach();
            } else {
                cx.open_url(&url_match.url);
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            // Do not pass the very first click into an unfocused mouse-reporting TUI pane
            // so clicking a split pane to focus it never triggers an accidental TUI action.
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Left,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.mouse_reported_button = Some(TermMouseButton::Left);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
                return;
            }
        }

        self.is_selecting = true;
        self.alt_click_pending = None;
        if event.modifiers.shift && event.click_count == 1 && self.terminal.has_selection() {
            self.terminal.update_selection(col, row, side);
        } else if event.modifiers.alt
            && event.click_count == 1
            && !event.modifiers.platform
            && !event.modifiers.control
        {
            // Option+Drag selects a rectangular column block; plain Option+Click jumps the prompt cursor.
            self.alt_click_pending = Some((col, row));
            self.terminal
                .start_selection(col, row, side, TermSelectionType::Block);
        } else {
            let selection_type = match event.click_count {
                2 => TermSelectionType::Semantic,
                3 => TermSelectionType::Lines,
                _ => TermSelectionType::Simple,
            };
            self.terminal.start_selection(col, row, side, selection_type);
        }
        cx.notify();
    }

    pub(super) fn on_middle_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = window.is_window_active();
        self.terminal.set_focused(self.is_focused);
        self.ime_marked_text = None;
        self.ime_selected_range = None;
        self.context_menu = None;
        cx.emit(TerminalViewEvent::Focused);

        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Middle,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.mouse_reported_button = Some(TermMouseButton::Middle);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
            }
            return;
        }

        // Standard terminal middle-click paste when mouse reporting is inactive (or bypassed with Shift).
        self.paste(&Paste, window, cx);
        cx.stop_propagation();
    }

    pub(super) fn on_right_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = window.is_window_active();
        self.terminal.set_focused(self.is_focused);
        self.ime_marked_text = None;
        self.ime_selected_range = None;
        cx.emit(TerminalViewEvent::Focused);

        // Forward right-click to mouse-aware TUIs unless Shift is held to open the context menu.
        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Right,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.context_menu = None;
                self.mouse_reported_button = Some(TermMouseButton::Right);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
                return;
            }
        }

        // Optional right-click smart copy/paste (hold Shift+Right-click to open the context menu).
        if self.right_click_copy_paste && !event.modifiers.shift {
            self.context_menu = None;
            if let Some(selected) = self.terminal.selection_text() {
                cx.write_to_clipboard(ClipboardItem::new_string(selected));
                self.terminal.clear_selection();
                cx.notify();
            } else {
                self.paste(&Paste, window, cx);
            }
            cx.stop_propagation();
            return;
        }

        if native_menu::is_supported() {
            let has_selection = self.terminal.has_selection();
            let logging_active = self.is_logging();
            let mcp_shared = crate::mcp::broker::global_broker()
                .shared_session_info(self.id)
                .is_some();
            let items = vec![
                NativeMenuItem::action_enabled(0, "Copy", has_selection),
                NativeMenuItem::action(9, "Copy Last Command Output"),
                NativeMenuItem::action(1, "Paste"),
                NativeMenuItem::action(14, "Select All"),
                NativeMenuItem::action(2, "Clear Terminal"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(11, "Connect SSH in This Pane…"),
                NativeMenuItem::action(12, "Quick Connect SSH…"),
                NativeMenuItem::action(
                    13,
                    if mcp_shared {
                        "Revoke MCP Access"
                    } else {
                        "Share Pane with MCP"
                    },
                ),
                NativeMenuItem::Separator,
                NativeMenuItem::action(3, "Split Right"),
                NativeMenuItem::action(4, "Split Down"),
                NativeMenuItem::action(5, "Close Pane"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(6, "Scroll to Bottom"),
                NativeMenuItem::action(7, "Reset Terminal"),
                NativeMenuItem::action(8, "Export Scrollback…"),
                NativeMenuItem::action(
                    10,
                    if logging_active {
                        "Stop Session Logging"
                    } else {
                        "Start Session Logging…"
                    },
                ),
            ];
            if let Some(menu_task) = native_menu::popup_context_menu(
                window,
                event.position,
                self.theme.is_ui_dark(),
                items,
                cx,
            ) {
                self.context_menu = None;
                self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                    let Some(choice) = menu_task.await else {
                        return;
                    };
                    let _ = weak.update_in(cx, |this, window, cx| match choice {
                        0 => this.copy(&Copy, window, cx),
                        1 => this.paste(&Paste, window, cx),
                        2 => this.clear_terminal(&ClearTerminal, window, cx),
                        3 => cx.emit(TerminalViewEvent::SplitRight),
                        4 => cx.emit(TerminalViewEvent::SplitDown),
                        5 => cx.emit(TerminalViewEvent::RequestClose),
                        6 => this.scroll_to_bottom(&ScrollToBottom, window, cx),
                        7 => this.reset_terminal_state(cx),
                        8 => cx.emit(TerminalViewEvent::RequestExportScrollback),
                        9 => this.copy_last_command_output_to_clipboard(cx),
                        10 => cx.emit(TerminalViewEvent::RequestToggleSessionLog),
                        11 => cx.emit(TerminalViewEvent::RequestConnectSsh),
                        12 => cx.emit(TerminalViewEvent::RequestQuickConnectSsh),
                        13 => cx.emit(TerminalViewEvent::RequestToggleShareMcp),
                        14 => this.select_all(&SelectAll, window, cx),
                        _ => {}
                    });
                }));
                cx.notify();
                cx.stop_propagation();
                return;
            }
        }

        let local = point(
            (event.position.x - self.view_origin.x).max(px(4.0)),
            (event.position.y - self.view_origin.y).max(px(4.0)),
        );
        self.context_menu = Some(local);
        cx.notify();
        cx.stop_propagation();
    }

    pub(super) fn on_modifiers_changed(
        &mut self,
        event: &ModifiersChangedEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        if self.shift_held != event.modifiers.shift {
            self.shift_held = event.modifiers.shift;
            if self.terminal.mouse_reporting_active() {
                changed = true;
            }
        }
        let link_mod = (cfg!(target_os = "macos") && event.modifiers.platform)
            || (!cfg!(target_os = "macos") && event.modifiers.control);
        let next_hover = if link_mod
            && !self.is_selecting
            && !self.scrollbar_hovered
            && self.scrollbar_dragging.is_none()
            && let Some(pos) = self.last_mouse_pos
        {
            let (col, row, _) = self.pixel_to_cell(pos);
            self.terminal.url_at_viewport(col, row)
        } else {
            None
        };
        if next_hover != self.hovered_url {
            self.hovered_url = next_hover;
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }

    pub(super) fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.last_mouse_pos = Some(event.position);
        if self.shift_held != event.modifiers.shift {
            self.shift_held = event.modifiers.shift;
            if self.terminal.mouse_reporting_active() {
                cx.notify();
            }
        }
        if let Some(grab_offset) = self.scrollbar_dragging {
            if event.pressed_button != Some(MouseButton::Left) {
                self.scrollbar_dragging = None;
                self.scrollbar_hovered =
                    self.current_scrollbar_metrics().is_some()
                        && self.is_in_scrollbar_hit_zone(event.position);
                cx.notify();
                return;
            }
            if let Some(metrics) = self.current_scrollbar_metrics() {
                let local_y = f32::from(event.position.y) - f32::from(self.view_origin.y);
                let offset = scrollbar_offset_for_thumb_top(
                    metrics,
                    local_y - grab_offset,
                    self.history_size,
                );
                if offset != self.display_offset {
                    self.display_offset = offset;
                    self.terminal.scroll_to_display_offset(offset);
                }
            }
            cx.notify();
            return;
        }

        let over_scrollbar = !self.is_selecting
            && self.current_scrollbar_metrics().is_some()
            && self.is_in_scrollbar_hit_zone(event.position);
        if over_scrollbar != self.scrollbar_hovered {
            self.scrollbar_hovered = over_scrollbar;
            cx.notify();
        }
        if over_scrollbar {
            if self.hovered_url.take().is_some() {
                cx.notify();
            }
            return;
        }

        if self.is_selecting {
            if event.pressed_button != Some(MouseButton::Left) {
                self.is_selecting = false;
                self.drag_select_pos = None;
                self._drag_scroll_task = None;
                return;
            }
            self.drag_select_pos = Some(event.position);
            let (col, row, side) = self.pixel_to_cell(event.position);
            if let Some((start_col, start_row)) = self.alt_click_pending
                && (col != start_col || row != start_row)
            {
                self.alt_click_pending = None;
            }
            self.terminal.update_selection(col, row, side);
            self.update_drag_autoscroll(cx);
            cx.notify();
            return;
        }

        let (col, row, _) = self.pixel_to_cell(event.position);

        // If a TUI drag button was held and released outside the window (so no mouse_up fired),
        // synthesize the missing Release event before processing further motion.
        if event.pressed_button.is_none()
            && let Some(btn) = self.mouse_reported_button.take()
        {
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            self.terminal
                .send_mouse(btn, MouseEventKind::Release, col, row, mods);
            self.last_mouse_cell = None;
        }

        if self.terminal.mouse_reporting_active()
            && !event.modifiers.shift
            && self.last_mouse_cell != Some((col, row))
        {
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            let sent = if let Some(btn) = self.mouse_reported_button {
                self.terminal
                    .send_mouse(btn, MouseEventKind::Drag, col, row, mods)
            } else {
                self.terminal.send_mouse(
                    TermMouseButton::None,
                    MouseEventKind::Move,
                    col,
                    row,
                    mods,
                )
            };
            if sent {
                self.last_mouse_cell = Some((col, row));
            }
        }

        let link_mod = (cfg!(target_os = "macos") && event.modifiers.platform)
            || (!cfg!(target_os = "macos") && event.modifiers.control);
        let next_hover = if link_mod {
            self.terminal.url_at_viewport(col, row)
        } else {
            None
        };
        if next_hover != self.hovered_url {
            self.hovered_url = next_hover;
            cx.notify();
        }
    }

    pub(super) fn on_mouse_up(
        &mut self,
        event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.scrollbar_dragging.take().is_some() {
            self.scrollbar_hovered =
                self.current_scrollbar_metrics().is_some()
                    && self.is_in_scrollbar_hit_zone(event.position);
            cx.notify();
            return;
        }
        let was_selecting = self.is_selecting;
        let alt_click = self.alt_click_pending.take();
        self.is_selecting = false;
        self.drag_select_pos = None;
        self._drag_scroll_task = None;
        if let Some((click_col, click_row)) = alt_click {
            self.terminal.clear_selection();
            if let Some(delta) = self.terminal.prompt_cursor_delta_for_click(click_col, click_row) {
                let key = if delta > 0 { "right" } else { "left" };
                let seq = fjord_term::input::encode_key(
                    key,
                    None,
                    KeyModifiers::default(),
                    self.terminal.mode(),
                )
                .unwrap_or_else(|| if delta > 0 { b"\x1b[C".to_vec() } else { b"\x1b[D".to_vec() });
                let steps = delta.unsigned_abs().min(512);
                let mut payload = Vec::with_capacity(seq.len() * steps);
                for _ in 0..steps {
                    payload.extend_from_slice(&seq);
                }
                self.reset_cursor_blink();
                self.terminal.write_bytes(&payload);
                if self.broadcast_enabled {
                    cx.emit(TerminalViewEvent::BroadcastBytes(payload));
                }
            }
            cx.notify();
        } else if was_selecting
            && self.copy_on_select
            && let Some(selected) = self.terminal.selection_text()
        {
            cx.write_to_clipboard(ClipboardItem::new_string(selected));
        }
        if let Some(btn) = self.mouse_reported_button.take() {
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            self.terminal
                .send_mouse(btn, MouseEventKind::Release, col, row, mods);
            self.last_mouse_cell = None;
        }
    }

    pub(super) fn update_drag_autoscroll(&mut self, cx: &mut Context<Self>) {
        let Some(pos) = self.drag_select_pos else {
            self._drag_scroll_task = None;
            return;
        };
        let rows = self.terminal.size().rows as f32;
        let top_y = f32::from(self.grid_origin.y);
        let bottom_y = top_y + rows * f32::from(self.line_height).max(1.0);
        let y = f32::from(pos.y);

        if y >= top_y && y <= bottom_y {
            self._drag_scroll_task = None;
            return;
        }
        if self._drag_scroll_task.is_some() {
            return;
        }

        let task = cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(45))
                    .await;
                let keep_going = cx
                    .update(|cx| {
                        let Some(entity) = weak.upgrade() else {
                            return false;
                        };
                        entity.update(cx, |this, cx| {
                            if !this.is_selecting {
                                this._drag_scroll_task = None;
                                return false;
                            }
                            let Some(pos) = this.drag_select_pos else {
                                this._drag_scroll_task = None;
                                return false;
                            };
                            let line_h = f32::from(this.line_height).max(1.0);
                            let rows = this.terminal.size().rows as f32;
                            let top_y = f32::from(this.grid_origin.y);
                            let bottom_y = top_y + rows * line_h;
                            let y = f32::from(pos.y);
                            let delta = if y < top_y {
                                ((top_y - y) / line_h).ceil().clamp(1.0, 4.0) as i32
                            } else if y > bottom_y {
                                -(((y - bottom_y) / line_h).ceil().clamp(1.0, 4.0) as i32)
                            } else {
                                this._drag_scroll_task = None;
                                return false;
                            };
                            this.terminal.scroll_lines(delta);
                            let (col, row, side) = this.pixel_to_cell(pos);
                            this.terminal.update_selection(col, row, side);
                            cx.notify();
                            true
                        })
                    });
                if !keep_going {
                    break;
                }
            }
        });
        self._drag_scroll_task = Some(task);
    }

    pub(super) fn on_scroll(
        &mut self,
        event: &ScrollEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let _perf = crate::perf::span("terminal.scroll");
        let now = Instant::now();
        // Reset stale sub-line scroll remainders after a gesture pause so the next scroll feels
        // immediately responsive without carrying leftover momentum from an earlier gesture.
        if self
            .last_scroll_at
            .is_some_and(|prev| now.saturating_duration_since(prev) > Duration::from_millis(250))
        {
            self.scroll_pixel_remainder = 0.0;
            self.scroll_pixel_remainder_x = 0.0;
            self.scroll_line_remainder = 0.0;
            self.scroll_line_remainder_x = 0.0;
        }
        self.last_scroll_at = Some(now);

        // Ctrl+Wheel (Windows/Linux) or Cmd+Wheel (macOS) zooms terminal font size.
        let zoom_mod = if cfg!(target_os = "macos") {
            event.modifiers.platform
                && !event.modifiers.control
                && !event.modifiers.alt
                && !event.modifiers.shift
        } else {
            event.modifiers.control
                && !event.modifiers.platform
                && !event.modifiers.alt
                && !event.modifiers.shift
        };
        if zoom_mod {
            let step = match event.delta {
                ScrollDelta::Lines(delta) => {
                    if delta.y > 0.0 {
                        1
                    } else if delta.y < 0.0 {
                        -1
                    } else {
                        0
                    }
                }
                ScrollDelta::Pixels(delta) => {
                    accumulate_scroll_step(&mut self.scroll_pixel_remainder, f32::from(delta.y), 24.0)
                }
            };
            if step > 0 {
                window.dispatch_action(Box::new(ZoomIn), cx);
            } else if step < 0 {
                window.dispatch_action(Box::new(ZoomOut), cx);
            }
            if step != 0 {
                cx.stop_propagation();
            }
            return;
        }

        let mouse_reporting = self.terminal.mouse_reporting_active() && !event.modifiers.shift;
        let (lines_x, lines_y) = match event.delta {
            ScrollDelta::Lines(delta) => {
                let step_x = accumulate_scroll_step(&mut self.scroll_line_remainder_x, delta.x, 1.0);
                let step_y = accumulate_scroll_step(&mut self.scroll_line_remainder, delta.y, 1.0);
                (step_x, step_y)
            }
            ScrollDelta::Pixels(delta) => {
                let dx = f32::from(delta.x);
                let dy = f32::from(delta.y);
                // Ignore unintended vertical jitter during horizontal-dominant Magic Mouse /
                // trackpad swipes when scrolling normal terminal scrollback.
                let effective_dy = if !mouse_reporting && dx.abs() > dy.abs() * 1.5 {
                    0.0
                } else {
                    dy
                };
                let line_px = f32::from(self.line_height).max(1.0);
                let col_px = (f32::from(self.cell_width) * 2.0).max(8.0);
                let step_y =
                    accumulate_scroll_step(&mut self.scroll_pixel_remainder, effective_dy, line_px);
                let step_x =
                    accumulate_scroll_step(&mut self.scroll_pixel_remainder_x, dx, col_px);
                (step_x, step_y)
            }
        };

        if lines_y != 0 || lines_x != 0 {
            self.hovered_url = None;
            if mouse_reporting {
                let (col, row, _) = self.pixel_to_cell(event.position);
                let mods = Self::gpui_modifiers_to_term(event.modifiers);
                if lines_y != 0 {
                    let btn = if lines_y > 0 {
                        TermMouseButton::WheelUp
                    } else {
                        TermMouseButton::WheelDown
                    };
                    for _ in 0..lines_y.unsigned_abs().min(10) {
                        self.terminal
                            .send_mouse(btn, MouseEventKind::Press, col, row, mods);
                    }
                }
                if lines_x != 0 {
                    let btn = if lines_x > 0 {
                        TermMouseButton::WheelLeft
                    } else {
                        TermMouseButton::WheelRight
                    };
                    for _ in 0..lines_x.unsigned_abs().min(10) {
                        self.terminal
                            .send_mouse(btn, MouseEventKind::Press, col, row, mods);
                    }
                }
                cx.stop_propagation();
                return;
            }
            if lines_y != 0 {
                self.terminal.scroll_lines(lines_y);
                cx.notify();
            }
        }
    }

    pub(super) fn on_drop_paths(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.exited.is_some() {
            return;
        }
        let dropped = paths.paths();
        if dropped.is_empty() {
            return;
        }

        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(true);
        cx.emit(TerminalViewEvent::Focused);

        // If the running TUI explicitly opted in via `OSC 7770;file-drop=<mime>` (and has
        // Bracketed Paste active), read matching local regular files on a background thread
        // and stream them inline as Base64 Data URIs without blocking the UI thread.
        let drop_policy = self.terminal.active_file_drop_policy();
        if drop_policy.is_enabled() && dropped.iter().any(|p| drop_policy.match_path(p).is_some()) {
            let owned_paths: Vec<std::path::PathBuf> = dropped.to_vec();
            let is_windows_local = cfg!(windows) && self.kind == SessionKind::Local;
            let shell_family =
                DropShellFamily::detect(is_windows_local, self.terminal.default_label());
            let bg = cx.background_executor().clone();
            cx.spawn(async move |weak, cx| {
                let paths_for_io = owned_paths.clone();
                let batch = bg
                    .spawn(async move {
                        prepare_inline_file_drops(
                            &paths_for_io,
                            &drop_policy,
                            MAX_INLINE_FILE_DROP_BYTES,
                        )
                    })
                    .await;
                cx.update(|cx| {
                    if let Some(view) = weak.upgrade() {
                        view.update(cx, |this, cx| {
                            if !batch.uris.is_empty() {
                                let count = batch.uris.len();
                                let payload = batch.uris.join("\n");
                                if this.terminal.send_inline_file_drop_payload(payload) {
                                    let size_label = format_inline_drop_bytes(batch.total_bytes);
                                    let noun = if count == 1 { "file" } else { "files" };
                                    let msg = if batch.oversized_count > 0 {
                                        format!(
                                            "Sent {count} {noun} ({size_label}) · {} skipped (>20 MiB)",
                                            batch.oversized_count
                                        )
                                    } else {
                                        format!("Sent {count} {noun} ({size_label})")
                                    };
                                    this.show_toast(msg, cx);
                                }
                            } else if batch.oversized_count > 0 {
                                this.show_toast(
                                    "File exceeds 20 MiB inline drop limit",
                                    cx,
                                );
                            } else if let Some(formatted) =
                                format_dropped_paths_for_shell(&owned_paths, shell_family)
                            {
                                this.perform_paste(formatted, cx);
                            }
                        });
                    }
                });
            })
            .detach();
            return;
        }

        let is_windows_local = cfg!(windows) && self.kind == SessionKind::Local;
        let shell_family = DropShellFamily::detect(is_windows_local, self.terminal.default_label());
        let Some(formatted) = format_dropped_paths_for_shell(dropped, shell_family) else {
            return;
        };
        self.perform_paste(formatted, cx);
    }

    pub(super) fn copy(&mut self, _: &Copy, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(selected) = self.terminal.selection_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(selected));
            if cfg!(target_os = "windows") {
                self.terminal.clear_selection();
                cx.notify();
            }
        } else if should_propagate_empty_copy(cfg!(target_os = "windows"), window.modifiers()) {
            cx.propagate();
        }
    }

    pub(super) fn copy_last_command_output(
        &mut self,
        _: &CopyLastCommandOutput,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.copy_last_command_output_to_clipboard(cx);
    }

    pub(crate) fn perform_paste(&mut self, text: String, cx: &mut Context<Self>) {
        self.terminal.paste_text(&text);
        if self.broadcast_enabled {
            cx.emit(TerminalViewEvent::BroadcastPaste(text));
        }
        cx.notify();
    }

    pub(super) fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if self.exited.is_some() || !matches!(self.ssh_reconnect, SshReconnectState::Idle) {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        if self.confirm_multiline_paste
            && let Some((title, detail)) = unsafe_paste_summary(&text)
        {
            let prompt = window.prompt(
                PromptLevel::Warning,
                &title,
                Some(&detail),
                &[PromptButton::ok("Paste"), PromptButton::cancel("Cancel")],
                cx,
            );
            cx.spawn_in(window, async move |weak, cx| {
                if matches!(prompt.await, Ok(0)) {
                    let _ = weak.update(cx, |this, cx| {
                        this.perform_paste(text, cx);
                    });
                }
            })
            .detach();
            return;
        }
        self.perform_paste(text, cx);
    }

    pub(super) fn select_all(&mut self, _: &SelectAll, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.select_all();
        cx.notify();
    }

    pub fn clear_terminal_and_scrollback(&mut self, cx: &mut Context<Self>) {
        self.terminal.clear_scrollback_and_screen();
        cx.notify();
    }

    pub(super) fn clear_terminal(&mut self, _: &ClearTerminal, _window: &mut Window, cx: &mut Context<Self>) {
        self.clear_terminal_and_scrollback(cx);
    }

    pub fn reset_terminal_state(&mut self, cx: &mut Context<Self>) {
        self.terminal.reset_terminal();
        // Leave `self.gpu_images` intact so `TerminalElement::prepaint` releases cleared Metal /
        // DirectX textures cleanly via `window.drop_image()` on the next frame without leaking VRAM.
        self.progress = ProgressState::None;
        self.ime_marked_text = None;
        self.ime_selected_range = None;
        self.mouse_reported_button = None;
        self.last_mouse_cell = None;
        self.cached_frame = None;
        cx.notify();
    }

    pub(super) fn reset_terminal(&mut self, _: &ResetTerminal, _window: &mut Window, cx: &mut Context<Self>) {
        self.reset_terminal_state(cx);
    }

    pub(super) fn scroll_page_up(&mut self, _: &ScrollPageUp, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_page_up();
        cx.notify();
    }

    pub(super) fn scroll_page_down(
        &mut self,
        _: &ScrollPageDown,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.terminal.scroll_page_down();
        cx.notify();
    }

    pub(super) fn scroll_to_top(
        &mut self,
        _: &ScrollToTop,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.terminal.scroll_to_top();
        cx.notify();
    }

    pub(super) fn scroll_to_bottom(
        &mut self,
        _: &ScrollToBottom,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.terminal.scroll_to_bottom();
        cx.notify();
    }

    pub(super) fn prev_prompt(&mut self, _: &PrevPrompt, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_to_prev_prompt();
        cx.notify();
    }

    pub(super) fn next_prompt(&mut self, _: &NextPrompt, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_to_next_prompt();
        cx.notify();
    }
}

#[cfg(test)]
mod windows_clipboard_tests {
    use super::*;

    #[test]
    fn empty_copy_propagates_ctrl_c_on_windows_but_not_ctrl_shift_c_or_macos() {
        let ctrl_only = gpui::Modifiers {
            control: true,
            ..Default::default()
        };
        let ctrl_shift = gpui::Modifiers {
            control: true,
            shift: true,
            ..Default::default()
        };
        assert!(should_propagate_empty_copy(true, ctrl_only));
        assert!(!should_propagate_empty_copy(true, ctrl_shift));
        assert!(!should_propagate_empty_copy(false, ctrl_only));
    }
}


