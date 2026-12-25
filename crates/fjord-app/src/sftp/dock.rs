//! Collapsible bottom dock with Transfer Queue and virtualized read-only selectable Activity Log.

use super::*;

impl SftpBrowserView {
    pub(super) fn has_log_selection(&self) -> bool {
        normalized_log_selection(self.log_selection).is_some()
    }

    pub(super) fn copy_log_selection(&self, cx: &mut Context<Self>) -> bool {
        let Some(text) = extract_selected_log_text(&self.log_entries, self.log_selection) else {
            return false;
        };
        if text.is_empty() {
            return false;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        true
    }

    pub(super) fn copy_full_log(&self, cx: &mut Context<Self>) {
        if self.log_entries.is_empty() {
            return;
        }
        let text: String = self
            .log_entries
            .iter()
            .rev()
            .map(ActivityLogEntry::full_line)
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    pub(super) fn select_all_log(&mut self, cx: &mut Context<Self>) {
        if let (Some(newest), Some(oldest)) = (self.log_entries.back(), self.log_entries.front()) {
            self.log_selection = Some((
                LogTextPos {
                    seq: newest.seq,
                    byte_idx: 0,
                },
                LogTextPos {
                    seq: oldest.seq,
                    byte_idx: oldest.full_line().len(),
                },
            ));
            self.log_focused = true;
            cx.notify();
        }
    }

    pub(super) fn hit_test_log_pos(&self, pos: Point<Pixels>) -> Option<LogTextPos> {
        let cache = self.log_layout.borrow();
        if cache.rows.is_empty() {
            return None;
        }

        // Direct vertical band hit first.
        let mut target: Option<&LogRowLayout> = cache
            .rows
            .iter()
            .find(|r| pos.y >= r.bounds.origin.y && pos.y <= r.bounds.bottom());

        if target.is_none() {
            let top = cache
                .rows
                .iter()
                .min_by(|a, b| a.bounds.origin.y.partial_cmp(&b.bounds.origin.y).unwrap_or(std::cmp::Ordering::Equal));
            let bottom = cache
                .rows
                .iter()
                .max_by(|a, b| a.bounds.origin.y.partial_cmp(&b.bounds.origin.y).unwrap_or(std::cmp::Ordering::Equal));

            if let Some(top_row) = top
                && pos.y < top_row.bounds.origin.y
            {
                return Some(LogTextPos {
                    seq: top_row.seq,
                    byte_idx: 0,
                });
            }
            if let Some(bot_row) = bottom
                && pos.y > bot_row.bounds.bottom()
            {
                return Some(LogTextPos {
                    seq: bot_row.seq,
                    byte_idx: bot_row.shaped.text.len(),
                });
            }

            // Tiny gap between rows: pick the vertically closest row.
            target = cache.rows.iter().min_by(|a, b| {
                let da = (f32::from(pos.y)
                    - (f32::from(a.bounds.origin.y) + f32::from(a.bounds.size.height) * 0.5))
                    .abs();
                let db = (f32::from(pos.y)
                    - (f32::from(b.bounds.origin.y) + f32::from(b.bounds.size.height) * 0.5))
                    .abs();
                da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal)
            });
        }

        let row = target?;
        let local_x = pos.x - row.bounds.origin.x;
        let len = row.shaped.text.len();
        let byte_idx = if local_x <= px(0.0) {
            0
        } else if local_x >= row.shaped.width {
            len
        } else {
            row.shaped.closest_index_for_x(local_x).min(len)
        };
        Some(LogTextPos {
            seq: row.seq,
            byte_idx,
        })
    }

    pub(super) fn log_mouse_down(
        &mut self,
        pos: Point<Pixels>,
        click_count: usize,
        shift: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus_handle.focus(window, cx);
        self.log_focused = true;
        self.active_field = ActiveTextField::None;
        self.context_menu = None;
        self.path_menu = None;

        let Some(hit) = self.hit_test_log_pos(pos) else {
            self.log_selection = None;
            self.log_dragging = false;
            cx.notify();
            return;
        };

        if click_count >= 3 {
            let line_len = self
                .log_entries
                .iter()
                .rev()
                .find(|e| e.seq == hit.seq)
                .map_or(hit.byte_idx, |e| e.full_line().len());
            self.log_selection = Some((
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: 0,
                },
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: line_len,
                },
            ));
            self.log_dragging = false;
        } else if click_count == 2 {
            let (ws, we) = self
                .log_entries
                .iter()
                .rev()
                .find(|e| e.seq == hit.seq)
                .map(|e| log_word_bounds_at(&e.full_line(), hit.byte_idx))
                .unwrap_or((hit.byte_idx, hit.byte_idx));
            self.log_selection = Some((
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: ws,
                },
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: we,
                },
            ));
            self.log_dragging = false;
        } else if shift
            && let Some((anchor, _)) = self.log_selection
        {
            self.log_selection = Some((anchor, hit));
            self.log_dragging = true;
        } else {
            self.log_selection = Some((hit, hit));
            self.log_dragging = true;
        }
        cx.notify();
    }

    pub(super) fn log_mouse_drag(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        if !self.log_dragging {
            return;
        }
        let Some(hit) = self.hit_test_log_pos(pos) else {
            return;
        };
        if let Some((anchor, head)) = self.log_selection
            && head != hit
        {
            self.log_selection = Some((anchor, hit));
            cx.notify();
        }
    }

    pub(super) fn open_log_context_menu(
        &mut self,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            return;
        }
        let has_sel = self.has_log_selection();
        let has_entries = !self.log_entries.is_empty();
        let items = vec![
            NativeMenuItem::action_enabled(1, "Copy", has_sel),
            NativeMenuItem::action_enabled(2, "Select All", has_entries),
            NativeMenuItem::Separator,
            NativeMenuItem::action_enabled(3, "Copy Full Log", has_entries),
            NativeMenuItem::action_enabled(4, "Clear Log", has_entries),
        ];
        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update(cx, |this, cx| match choice {
                    1 => {
                        this.copy_log_selection(cx);
                    }
                    2 => this.select_all_log(cx),
                    3 => this.copy_full_log(cx),
                    4 => {
                        this.log_entries.clear();
                        this.log_selection = None;
                        this.log_dragging = false;
                        this.has_unread_log_error = false;
                        cx.notify();
                    }
                    _ => {}
                });
            }));
        }
    }


    pub(super) fn render_dock(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let active_count = self.queue_counts.active();
        let failed_count = self.queue_counts.failed;
        let done_count = self.queue_counts.done();

        let tab_btn = |id: &'static str, label: String, active: bool, tab: DockTab| {
            div()
                .id(id)
                .px(px(10.0))
                .h(px(24.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .bg(if active {
                    theme.button_hover_bg
                } else {
                    Hsla::from(rgba(0x00000000))
                })
                .text_size(px(11.5))
                .text_color(if active {
                    theme.text_primary
                } else {
                    theme.text_secondary
                })
                .cursor_pointer()
                .hover(|h| h.text_color(theme.text_primary))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.dock_tab = tab;
                        if tab == DockTab::Log {
                            this.has_unread_log_error = false;
                        }
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .child(label)
        };

        let dock_body: AnyElement = match self.dock_tab {
            DockTab::Queue => {
                let queue_len = self.queue.len();
                if queue_len == 0 {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child("No queued transfers — double-click a file, drag files onto the Remote pane, or use right-click.")
                        .into_any_element()
                } else {
                    let row_theme = theme.clone();
                    let danger_color: Hsla = if theme.is_ui_dark() {
                        rgb(0xe06c75).into()
                    } else {
                        rgb(0xdc2626).into()
                    };
                    let warn_color: Hsla = if theme.is_ui_dark() {
                        rgb(0xe5c07b).into()
                    } else {
                        rgb(0xb45309).into()
                    };
                    // Virtualized O(1) queue rendering — renders only the visible rows even with 10,000+ queued files.
                    let mut list = uniform_list(
                        "sftp-queue-list",
                        queue_len,
                        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                            let len = this.queue.len();
                            range
                                .filter_map(|vis_idx| {
                                    let q_idx = len.checked_sub(1 + vis_idx)?;
                                    let item = this.queue.get(q_idx)?;
                                    let item_id = item.id;
                                    let ratio = item.progress_ratio();
                                    let dir_badge = match item.direction {
                                        TransferDirection::Upload => "↑ Upload",
                                        TransferDirection::Download => "↓ Download",
                                    };
                                    let status_text = match &item.status {
                                        TransferStatus::Queued => "Queued".to_string(),
                                        TransferStatus::Running => {
                                            let total_str = item
                                                .total
                                                .map(format_bytes)
                                                .unwrap_or_else(|| "?".to_string());
                                            let speed_str = if item.speed_bps > 1.0 {
                                                format!(
                                                    " · {}/s",
                                                    format_bytes(item.speed_bps as u64)
                                                )
                                            } else {
                                                String::new()
                                            };
                                            format!(
                                                "{} / {}{speed_str}",
                                                format_bytes(item.transferred),
                                                total_str
                                            )
                                        }
                                        TransferStatus::AwaitingConflict => {
                                            "Waiting for decision…".to_string()
                                        }
                                        TransferStatus::Completed => item
                                            .detail
                                            .clone()
                                            .unwrap_or_else(|| "Completed".to_string()),
                                        TransferStatus::Skipped => "Skipped".to_string(),
                                        TransferStatus::Cancelled => "Cancelled".to_string(),
                                        TransferStatus::Failed(err) => err.clone(),
                                    };
                                    let status_color = match &item.status {
                                        TransferStatus::Completed => row_theme.status_active,
                                        TransferStatus::Failed(_) => danger_color,
                                        TransferStatus::AwaitingConflict
                                        | TransferStatus::Skipped => warn_color,
                                        TransferStatus::Running => row_theme.accent,
                                        _ => row_theme.text_muted,
                                    };
                                    let can_cancel = matches!(
                                        item.status,
                                        TransferStatus::Running
                                            | TransferStatus::Queued
                                            | TransferStatus::AwaitingConflict
                                    );
                                    let can_retry = matches!(
                                        item.status,
                                        TransferStatus::Failed(_) | TransferStatus::Cancelled
                                    );

                                    Some(
                                        div()
                                            .id(("sftp-q-row", vis_idx))
                                            .h(px(40.0))
                                            .w_full()
                                            .px(px(12.0))
                                            .border_b_1()
                                            .border_color(row_theme.chrome_border.opacity(0.6))
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .child(
                                                div()
                                                    .w(px(74.0))
                                                    .text_size(px(10.5))
                                                    .text_color(row_theme.text_muted)
                                                    .child(dir_badge),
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
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap(px(10.0))
                                                            .child(
                                                                div()
                                                                    .text_size(px(11.5))
                                                                    .text_color(
                                                                        row_theme.text_primary,
                                                                    )
                                                                    .overflow_hidden()
                                                                    .whitespace_nowrap()
                                                                    .text_ellipsis()
                                                                    .child(
                                                                        item.display_name.clone(),
                                                                    ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.5))
                                                                    .text_color(status_color)
                                                                    .whitespace_nowrap()
                                                                    .child(status_text),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .h(px(3.0))
                                                            .rounded(px(2.0))
                                                            .bg(row_theme.tab_hover_bg)
                                                            .overflow_hidden()
                                                            .child(
                                                                div()
                                                                    .h_full()
                                                                    .w(gpui::relative(ratio))
                                                                    .bg(status_color),
                                                            ),
                                                    ),
                                            )
                                            .when(can_cancel, |r| {
                                                r.child(
                                                    div()
                                                        .id(("sftp-q-cancel", vis_idx))
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(4.0))
                                                        .bg(row_theme.tab_hover_bg)
                                                        .text_size(px(10.5))
                                                        .text_color(row_theme.text_secondary)
                                                        .cursor_pointer()
                                                        .hover(|h| h.bg(row_theme.button_hover_bg))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                if let Some(&idx) =
                                                                    this.queue_index.get(&item_id)
                                                                    && idx < this.queue.len()
                                                                {
                                                                    this.queue[idx]
                                                                        .cancel_flag
                                                                        .store(
                                                                            true,
                                                                            Ordering::Release,
                                                                        );
                                                                    if this.queue[idx].status
                                                                        != TransferStatus::Running
                                                                    {
                                                                        this.set_item_status(
                                                                            idx,
                                                                            TransferStatus::Cancelled,
                                                                        );
                                                                        this.queue[idx].detail =
                                                                            Some(
                                                                                "Cancelled"
                                                                                    .to_string(),
                                                                            );
                                                                    }
                                                                }
                                                                this.pending_conflicts
                                                                    .retain(|c| c.item_id != item_id);
                                                                if this
                                                                    .active_conflict
                                                                    .as_ref()
                                                                    .is_some_and(|c| {
                                                                        c.item_id == item_id
                                                                    })
                                                                {
                                                                    this.active_conflict = None;
                                                                    this.advance_pending_conflict(cx);
                                                                }
                                                                cx.emit(SftpViewEvent::StateChanged);
                                                                cx.notify();
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Cancel"),
                                                )
                                            })
                                            .when(can_retry, |r| {
                                                r.child(
                                                    div()
                                                        .id(("sftp-q-retry", vis_idx))
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(4.0))
                                                        .bg(row_theme.tab_hover_bg)
                                                        .text_size(px(10.5))
                                                        .text_color(row_theme.accent)
                                                        .cursor_pointer()
                                                        .hover(|h| h.bg(row_theme.button_hover_bg))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                if let Some(&idx) =
                                                                    this.queue_index.get(&item_id)
                                                                    && idx < this.queue.len()
                                                                {
                                                                    this.set_item_status(
                                                                        idx,
                                                                        TransferStatus::Queued,
                                                                    );
                                                                    this.queue[idx].transferred = 0;
                                                                    this.queue[idx].speed_bps = 0.0;
                                                                    this.queue[idx].detail = None;
                                                                    this.queue[idx]
                                                                        .conflict_override = None;
                                                                    this.queue[idx]
                                                                        .cancel_flag
                                                                        .store(
                                                                            false,
                                                                            Ordering::Release,
                                                                        );
                                                                    this.next_queued_cursor =
                                                                        this.next_queued_cursor
                                                                            .min(idx);
                                                                }
                                                                this.pump_queue(cx);
                                                                cx.emit(SftpViewEvent::StateChanged);
                                                                cx.notify();
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Retry"),
                                                )
                                            }),
                                    )
                                })
                                .collect()
                        }),
                    )
                    .size_full()
                    .track_scroll(&self.queue_scroll);
                    list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                    list.into_any_element()
                }
            }
            DockTab::Log => {
                let log_len = self.log_entries.len();
                let row_theme = theme.clone();
                let mono_font = self.mono_font_family.clone();
                let danger_color: Hsla = if theme.is_ui_dark() {
                    rgb(0xe06c75).into()
                } else {
                    rgb(0xdc2626).into()
                };
                let warn_color: Hsla = if theme.is_ui_dark() {
                    rgb(0xe5c07b).into()
                } else {
                    rgb(0xb45309).into()
                };
                let sel_bg: Hsla = if theme.is_ui_dark() {
                    rgba(0x528bff55).into()
                } else {
                    rgba(0x3b82f648).into()
                };
                let frame_gen = self.log_frame_gen.get().wrapping_add(1);
                self.log_frame_gen.set(frame_gen);
                let layout_for_list = Rc::clone(&self.log_layout);
                let selection = self.log_selection;
                let is_dragging = self.log_dragging;
                let weak_drag = cx.entity().downgrade();

                // Virtualized O(visible rows) selectable read-only Activity Log.
                let mut list = uniform_list(
                    "sftp-log-list",
                    log_len,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, _cx| {
                        let len = this.log_entries.len();
                        range
                            .filter_map(|vis_idx| {
                                let l_idx = len.checked_sub(1 + vis_idx)?;
                                let entry = this.log_entries.get(l_idx)?;
                                let seq = entry.seq;
                                let full_text: SharedString = entry.full_line().into();
                                let prefix_len = entry.timestamp_prefix_len();
                                let level_color = match entry.level {
                                    LogLevel::Info => row_theme.text_secondary,
                                    LogLevel::Success => row_theme.status_active,
                                    LogLevel::Warn => warn_color,
                                    LogLevel::Error => danger_color,
                                };
                                let ts_color = row_theme.text_muted;
                                let font_family = mono_font.clone();
                                let layout_ref = Rc::clone(&layout_for_list);
                                let sel_range =
                                    log_row_selection_range(selection, seq, full_text.len());

                                Some(
                                    div()
                                        .id(("sftp-log-row", vis_idx))
                                        .h(px(20.0))
                                        .w_full()
                                        .px(px(12.0))
                                        .cursor_text()
                                        .child(
                                            canvas(
                                                move |bounds, window, _cx| {
                                                    let font = Font {
                                                        family: font_family.clone(),
                                                        features: Default::default(),
                                                        fallbacks: None,
                                                        weight: FontWeight::NORMAL,
                                                        style: Default::default(),
                                                    };
                                                    let mut runs = Vec::with_capacity(2);
                                                    let split = prefix_len.min(full_text.len());
                                                    if split > 0 {
                                                        runs.push(TextRun {
                                                            len: split,
                                                            font: font.clone(),
                                                            color: ts_color,
                                                            background_color: None,
                                                            underline: None,
                                                            strikethrough: None,
                                                        });
                                                    }
                                                    let msg_len =
                                                        full_text.len().saturating_sub(split);
                                                    if msg_len > 0 {
                                                        runs.push(TextRun {
                                                            len: msg_len,
                                                            font,
                                                            color: level_color,
                                                            background_color: None,
                                                            underline: None,
                                                            strikethrough: None,
                                                        });
                                                    }
                                                    let shaped = window.text_system().shape_line(
                                                        full_text.clone(),
                                                        px(11.0),
                                                        &runs,
                                                        None,
                                                    );
                                                    let sel_pixels =
                                                        sel_range.map(|(s, e, extends)| {
                                                            let sx =
                                                                f32::from(shaped.x_for_index(s));
                                                            let ex = if extends {
                                                                f32::from(shaped.width) + 6.0
                                                            } else {
                                                                f32::from(shaped.x_for_index(e))
                                                            };
                                                            (sx, ex)
                                                        });
                                                    let mut cache = layout_ref.borrow_mut();
                                                    if cache.frame_gen != frame_gen {
                                                        cache.frame_gen = frame_gen;
                                                        cache.rows.clear();
                                                    }
                                                    if let Some(existing) =
                                                        cache.rows.iter_mut().find(|r| r.seq == seq)
                                                    {
                                                        existing.bounds = bounds;
                                                        existing.shaped = shaped.clone();
                                                    } else {
                                                        cache.rows.push(LogRowLayout {
                                                            seq,
                                                            bounds,
                                                            shaped: shaped.clone(),
                                                        });
                                                    }
                                                    (shaped, sel_pixels)
                                                },
                                                move |bounds, (shaped, sel_pixels), window, cx| {
                                                    let text_h = px(11.0 * 1.25);
                                                    let text_top = bounds.origin.y
                                                        + (bounds.size.height - text_h) * 0.5;
                                                    window.with_content_mask(
                                                        Some(ContentMask { bounds }),
                                                        |window| {
                                                            if let Some((sx, ex)) = sel_pixels {
                                                                let sel_w =
                                                                    px((ex - sx).max(2.0));
                                                                window.paint_quad(fill(
                                                                    Bounds::new(
                                                                        point(
                                                                            bounds.origin.x
                                                                                + px(sx),
                                                                            bounds.origin.y
                                                                                + px(1.0),
                                                                        ),
                                                                        size(
                                                                            sel_w,
                                                                            bounds.size.height
                                                                                - px(2.0),
                                                                        ),
                                                                    ),
                                                                    sel_bg,
                                                                ));
                                                            }
                                                            let _ = shaped.paint(
                                                                point(bounds.origin.x, text_top),
                                                                text_h,
                                                                TextAlign::Left,
                                                                None,
                                                                window,
                                                                cx,
                                                            );
                                                        },
                                                    );
                                                },
                                            )
                                            .size_full(),
                                        ),
                                )
                            })
                            .collect()
                    }),
                )
                .size_full()
                .py(px(4.0))
                .track_scroll(&self.log_scroll);
                list.interactivity().base_style.restrict_scroll_to_axis = Some(true);

                div()
                    .id("sftp-log-viewport")
                    .relative()
                    .size_full()
                    .cursor_text()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                            this.log_mouse_down(
                                ev.position,
                                ev.click_count,
                                ev.modifiers.shift,
                                window,
                                cx,
                            );
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                            this.focus_handle.focus(window, cx);
                            this.log_focused = true;
                            this.active_field = ActiveTextField::None;
                            this.open_log_context_menu(ev.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(list)
                    .when(is_dragging, |viewport| {
                        let weak_move = weak_drag.clone();
                        let weak_up = weak_drag;
                        viewport.child(
                            canvas(
                                |_, _, _| {},
                                move |_, _, window, _cx| {
                                    let wm = weak_move.clone();
                                    window.on_mouse_event(
                                        move |event: &MouseMoveEvent, phase, _window, cx| {
                                            if phase == DispatchPhase::Bubble {
                                                let _ = wm.update(cx, |this, cx| {
                                                    if this.log_dragging {
                                                        if event.pressed_button
                                                            != Some(MouseButton::Left)
                                                        {
                                                            this.log_dragging = false;
                                                            cx.notify();
                                                        } else {
                                                            this.log_mouse_drag(event.position, cx);
                                                        }
                                                    }
                                                });
                                            }
                                        },
                                    );
                                    let wu = weak_up.clone();
                                    window.on_mouse_event(
                                        move |_event: &MouseUpEvent, phase, _window, cx| {
                                            if phase == DispatchPhase::Bubble {
                                                let _ = wu.update(cx, |this, cx| {
                                                    if this.log_dragging {
                                                        this.log_dragging = false;
                                                        cx.notify();
                                                    }
                                                });
                                            }
                                        },
                                    );
                                },
                            )
                            .absolute()
                            .size(px(0.0)),
                        )
                    })
                    .into_any_element()
            }
        };

        let queue_eta = self.queue_eta_summary();
        let eta_progress_ratio = queue_eta.map(|(done, total, _, _)| {
            if total == 0 {
                0.0f32
            } else {
                (done as f64 / total as f64).clamp(0.0, 1.0) as f32
            }
        });
        let eta_label = queue_eta.map(|(done, total, speed_bps, eta_secs)| {
            let mut parts = Vec::new();
            if total > 0 {
                parts.push(format!("{} / {}", format_bytes(done), format_bytes(total)));
            }
            if speed_bps > 1.0 {
                parts.push(format!("{}/s", format_bytes(speed_bps as u64)));
            }
            if let Some(secs) = eta_secs {
                parts.push(format!("{} left", format_eta_seconds(secs)));
            }
            parts.join(" · ")
        });

        div()
            .flex_none()
            .h(px(190.0))
            .w_full()
            .bg(theme.modal_bg())
            .border_t_1()
            .border_color(theme.chrome_border)
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_none()
                    .relative()
                    .h(px(32.0))
                    .px(px(10.0))
                    .bg(theme.chrome_bg)
                    .border_b_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(tab_btn(
                                "sftp-dock-tab-queue",
                                if active_count > 0 {
                                    format!("Transfer Queue ({active_count})")
                                } else {
                                    "Transfer Queue".to_string()
                                },
                                self.dock_tab == DockTab::Queue,
                                DockTab::Queue,
                            ))
                            .child(tab_btn(
                                "sftp-dock-tab-log",
                                format!("Activity Log ({})", self.log_entries.len()),
                                self.dock_tab == DockTab::Log,
                                DockTab::Log,
                            ))
                            .when_some(eta_label.filter(|s| !s.is_empty()), |bar, summary| {
                                bar.child(
                                    div()
                                        .pl(px(8.0))
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .whitespace_nowrap()
                                        .child(summary),
                                )
                            }),
                    )
                    .when_some(eta_progress_ratio, |hdr, ratio| {
                        hdr.child(
                            div()
                                .absolute()
                                .left_0()
                                .right_0()
                                .bottom_0()
                                .h(px(2.0))
                                .bg(theme.tab_hover_bg)
                                .child(
                                    div()
                                        .h_full()
                                        .w(gpui::relative(ratio))
                                        .bg(theme.accent),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .when(self.dock_tab == DockTab::Queue, |bar| {
                                bar.child(
                                    div()
                                        .id("sftp-q-pause-btn")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.queue_paused = !this.queue_paused;
                                                if !this.queue_paused {
                                                    this.pump_queue(cx);
                                                }
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(if self.queue_paused {
                                            "Resume Queue"
                                        } else {
                                            "Pause Queue"
                                        }),
                                )
                                .when(failed_count > 0, |b| {
                                    b.child(
                                        div()
                                            .id("sftp-q-retry-failed")
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.tab_hover_bg)
                                            .text_size(px(11.0))
                                            .text_color(theme.accent)
                                            .cursor_pointer()
                                            .hover(|h| h.bg(theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    for idx in 0..this.queue.len() {
                                                        if matches!(
                                                            this.queue[idx].status,
                                                            TransferStatus::Failed(_)
                                                        ) {
                                                            this.set_item_status(
                                                                idx,
                                                                TransferStatus::Queued,
                                                            );
                                                            this.queue[idx].transferred = 0;
                                                            this.queue[idx].speed_bps = 0.0;
                                                            this.queue[idx].detail = None;
                                                            this.queue[idx].conflict_override =
                                                                None;
                                                            this.queue[idx]
                                                                .cancel_flag
                                                                .store(false, Ordering::Release);
                                                            this.next_queued_cursor =
                                                                this.next_queued_cursor.min(idx);
                                                        }
                                                    }
                                                    this.pump_queue(cx);
                                                    cx.emit(SftpViewEvent::StateChanged);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(format!("Retry Failed ({failed_count})")),
                                    )
                                })
                                .when(done_count > 0, |b| {
                                    b.child(
                                        div()
                                            .id("sftp-q-clear-done")
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.tab_hover_bg)
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| h.bg(theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.queue.retain(|i| {
                                                        !matches!(
                                                            i.status,
                                                            TransferStatus::Completed
                                                                | TransferStatus::Skipped
                                                                | TransferStatus::Cancelled
                                                        )
                                                    });
                                                    this.queue_index.clear();
                                                    this.queue_counts = QueueCounts::default();
                                                    for (i, item) in this.queue.iter().enumerate() {
                                                        this.queue_index.insert(item.id, i);
                                                        this.queue_counts.inc(&item.status);
                                                    }
                                                    this.next_queued_cursor = 0;
                                                    if this.queue.is_empty() {
                                                        this.default_conflict_policy = None;
                                                    }
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Clear Done"),
                                    )
                                })
                            })
                            .when(self.dock_tab == DockTab::Log, |bar| {
                                bar.child(
                                    div()
                                        .id("sftp-log-copy")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                let text: String = this
                                                    .log_entries
                                                    .iter()
                                                    .map(|e| {
                                                        format!("[{}] {}", e.timestamp, e.message)
                                                    })
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    text,
                                                ));
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Copy Log"),
                                )
                                .child(
                                    div()
                                        .id("sftp-log-clear")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.log_entries.clear();
                                                this.log_selection = None;
                                                this.log_dragging = false;
                                                this.has_unread_log_error = false;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Clear"),
                                )
                            })
                            .child(
                                div()
                                    .id("sftp-dock-close")
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(12.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.dock_open = false;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    ),
            )
            .child(div().flex_1().min_h_0().w_full().child(dock_body))
            .into_any_element()
    }

}
