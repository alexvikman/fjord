//! Collapsible bottom dock with Transfer Queue and virtualized read-only selectable Activity Log.

use super::*;

const LOG_ROW_H: f32 = 20.0;
const LOG_PAD_Y: f32 = 4.0;
const LOG_SB_HIT_W: f32 = 14.0;
const LOG_SB_MIN_THUMB: f32 = 24.0;
const LOG_SB_PAD_Y: f32 = 3.0;
const DOCK_MIN_HEIGHT: f32 = 110.0;
const DOCK_MAX_HEIGHT: f32 = 520.0;

#[derive(Clone, Copy)]
struct LogScrollbarMetrics {
    thumb_top: f32,
    thumb_h: f32,
    track_top: f32,
    track_h: f32,
    max_scroll: f32,
}

fn compute_log_scrollbar(
    item_count: usize,
    scroll_y: f32,
    viewport_h: f32,
    reported_max_scroll: f32,
) -> Option<LogScrollbarMetrics> {
    if item_count == 0 || viewport_h <= LOG_SB_PAD_Y * 2.0 + 1.0 {
        return None;
    }
    let estimated_max = (item_count as f32 * LOG_ROW_H + LOG_PAD_Y * 2.0 - viewport_h).max(0.0);
    let max_scroll = if reported_max_scroll > 0.5 {
        reported_max_scroll
    } else {
        estimated_max
    };
    if max_scroll <= 0.5 {
        return None;
    }
    let total_h = viewport_h + max_scroll;
    let track_top = LOG_SB_PAD_Y;
    let track_h = (viewport_h - LOG_SB_PAD_Y * 2.0).max(1.0);
    let thumb_h = ((viewport_h / total_h) * track_h)
        .max(LOG_SB_MIN_THUMB)
        .min(track_h);
    let max_travel = (track_h - thumb_h).max(0.0);
    let ratio = (scroll_y / max_scroll).clamp(0.0, 1.0);
    let thumb_top = track_top + ratio * max_travel;
    Some(LogScrollbarMetrics {
        thumb_top,
        thumb_h,
        track_top,
        track_h,
        max_scroll,
    })
}

fn log_scroll_for_thumb_top(metrics: LogScrollbarMetrics, target_top: f32) -> f32 {
    let max_travel = (metrics.track_h - metrics.thumb_h).max(0.0);
    if max_travel <= 0.0 {
        return 0.0;
    }
    let ratio = ((target_top - metrics.track_top) / max_travel).clamp(0.0, 1.0);
    ratio * metrics.max_scroll
}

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
        // Auto-scroll the Activity Log when dragging selection past the top or bottom viewport edge.
        if let Some(vp) = *self.log_viewport_bounds.borrow() {
            let py = f32::from(pos.y);
            let top = f32::from(vp.origin.y);
            let bottom = f32::from(vp.bottom());
            let delta = if py < top {
                -((top - py).clamp(4.0, 32.0))
            } else if py > bottom {
                (py - bottom).clamp(4.0, 32.0)
            } else {
                0.0
            };
            if delta.abs() > 0.1 {
                let state = self.log_scroll.0.borrow();
                let cur_y = (-f32::from(state.base_handle.offset().y)).max(0.0);
                let max_y = f32::from(state.base_handle.max_offset().y).max(
                    (self.log_entries.len() as f32 * LOG_ROW_H
                        + LOG_PAD_Y * 2.0
                        - f32::from(vp.size.height))
                    .max(0.0),
                );
                let next_y = (cur_y + delta).clamp(0.0, max_y);
                state.base_handle.set_offset(point(px(0.0), px(-next_y)));
                cx.notify();
            }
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

    fn current_log_scrollbar(&self) -> Option<(LogScrollbarMetrics, Bounds<Pixels>)> {
        let vp = (*self.log_viewport_bounds.borrow())?;
        let state = self.log_scroll.0.borrow();
        let scroll_y = (-f32::from(state.base_handle.offset().y)).max(0.0);
        let reported_max = f32::from(state.base_handle.max_offset().y).max(0.0);
        let metrics = compute_log_scrollbar(
            self.log_entries.len(),
            scroll_y,
            f32::from(vp.size.height),
            reported_max,
        )?;
        Some((metrics, vp))
    }

    fn set_log_scroll_y(&self, next_y: f32) {
        let state = self.log_scroll.0.borrow();
        state.base_handle.set_offset(point(px(0.0), px(-next_y.max(0.0))));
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
                                                                this.requeue_transfer_item(item_id);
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

                let log_vp_bounds = Rc::clone(&self.log_viewport_bounds);
                let log_sb_dragging = self.log_scrollbar_dragging.is_some();
                let log_sb_hovered = self.log_scrollbar_hovered;
                let log_sb_metrics = self.current_log_scrollbar().map(|(m, _)| m);
                let log_sb_color = theme.text_muted;

                div()
                    .id("sftp-log-viewport")
                    .relative()
                    .size_full()
                    .cursor_text()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                            if let Some((metrics, vp)) = this.current_log_scrollbar() {
                                let local_x = f32::from(ev.position.x - vp.origin.x);
                                let local_y = f32::from(ev.position.y - vp.origin.y);
                                let vw = f32::from(vp.size.width);
                                if vw > LOG_SB_HIT_W
                                    && local_x >= vw - LOG_SB_HIT_W
                                    && local_x <= vw
                                {
                                    let grab = if local_y >= metrics.thumb_top
                                        && local_y <= metrics.thumb_top + metrics.thumb_h
                                    {
                                        local_y - metrics.thumb_top
                                    } else {
                                        let half = metrics.thumb_h * 0.5;
                                        let next = log_scroll_for_thumb_top(metrics, local_y - half);
                                        this.set_log_scroll_y(next);
                                        half
                                    };
                                    this.log_scrollbar_dragging = Some(grab);
                                    this.log_scrollbar_hovered = true;
                                    this.log_dragging = false;
                                    cx.notify();
                                    cx.stop_propagation();
                                    return;
                                }
                            }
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
                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                        if this.log_scrollbar_dragging.is_some() {
                            return;
                        }
                        let over = this.current_log_scrollbar().is_some_and(|(_, vp)| {
                            let local_x = f32::from(ev.position.x - vp.origin.x);
                            let vw = f32::from(vp.size.width);
                            vw > LOG_SB_HIT_W && local_x >= vw - LOG_SB_HIT_W && local_x <= vw
                        });
                        if over != this.log_scrollbar_hovered {
                            this.log_scrollbar_hovered = over;
                            cx.notify();
                        }
                    }))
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
                    .child(
                        canvas(
                            move |bounds, _, _| {
                                *log_vp_bounds.borrow_mut() = Some(bounds);
                            },
                            |_, _, _, _| {},
                        )
                        .absolute()
                        .inset_0()
                        .size_full(),
                    )
                    .child(list)
                    .when_some(log_sb_metrics, |viewport, metrics| {
                        let active = log_sb_hovered || log_sb_dragging;
                        let thumb_w = if active { 7.0 } else { 5.0 };
                        let thumb_bg = if log_sb_dragging {
                            log_sb_color.opacity(0.8)
                        } else if log_sb_hovered {
                            log_sb_color.opacity(0.6)
                        } else {
                            log_sb_color.opacity(0.35)
                        };
                        viewport.child(
                            div()
                                .absolute()
                                .top(px(metrics.thumb_top))
                                .right(px(3.0))
                                .w(px(thumb_w))
                                .h(px(metrics.thumb_h))
                                .rounded(px(thumb_w * 0.5))
                                .bg(thumb_bg)
                                .cursor_pointer(),
                        )
                    })
                    .when(is_dragging || log_sb_dragging, |viewport| {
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
                                                    if let Some(grab) = this.log_scrollbar_dragging {
                                                        if event.pressed_button
                                                            != Some(MouseButton::Left)
                                                        {
                                                            this.log_scrollbar_dragging = None;
                                                            this.log_scrollbar_hovered = false;
                                                            cx.notify();
                                                        } else if let Some((metrics, vp)) =
                                                            this.current_log_scrollbar()
                                                        {
                                                            let local_y = f32::from(
                                                                event.position.y - vp.origin.y,
                                                            );
                                                            let next = log_scroll_for_thumb_top(
                                                                metrics,
                                                                local_y - grab,
                                                            );
                                                            this.set_log_scroll_y(next);
                                                            cx.notify();
                                                        }
                                                    } else if this.log_dragging {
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
                                                    let mut changed = false;
                                                    if this.log_dragging {
                                                        this.log_dragging = false;
                                                        changed = true;
                                                    }
                                                    if this.log_scrollbar_dragging.take().is_some()
                                                    {
                                                        changed = true;
                                                    }
                                                    if changed {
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

        let dock_resizing = self.dock_resizing.is_some();
        let weak_resize = cx.entity().downgrade();

        div()
            .flex_none()
            .relative()
            .h(px(self.dock_height))
            .w_full()
            .bg(theme.modal_bg())
            .border_t_1()
            .border_color(theme.chrome_border)
            .flex()
            .flex_col()
            // Top edge resize handle so the user can drag the dock taller or shorter
            .child(
                div()
                    .id("sftp-dock-resize-handle")
                    .absolute()
                    .top(px(-3.0))
                    .left_0()
                    .right_0()
                    .h(px(6.0))
                    .cursor_row_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, _, cx| {
                            this.dock_resizing = Some((f32::from(ev.position.y), this.dock_height));
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
            )
            .when(dock_resizing, |dock| {
                let wm = weak_resize.clone();
                let wu = weak_resize;
                dock.child(
                    canvas(
                        |_, _, _| {},
                        move |_, _, window, _cx| {
                            let wm = wm.clone();
                            window.on_mouse_event(
                                move |event: &MouseMoveEvent, phase, _window, cx| {
                                    if phase == DispatchPhase::Bubble {
                                        let _ = wm.update(cx, |this, cx| {
                                            if let Some((start_y, start_h)) = this.dock_resizing {
                                                if event.pressed_button != Some(MouseButton::Left) {
                                                    this.dock_resizing = None;
                                                    cx.notify();
                                                } else {
                                                    let dy = start_y - f32::from(event.position.y);
                                                    let next_h = (start_h + dy)
                                                        .clamp(DOCK_MIN_HEIGHT, DOCK_MAX_HEIGHT);
                                                    if (next_h - this.dock_height).abs() > 0.5 {
                                                        this.dock_height = next_h;
                                                        cx.notify();
                                                    }
                                                }
                                            }
                                        });
                                    }
                                },
                            );
                            let wu = wu.clone();
                            window.on_mouse_event(
                                move |_event: &MouseUpEvent, phase, _window, cx| {
                                    if phase == DispatchPhase::Bubble {
                                        let _ = wu.update(cx, |this, cx| {
                                            if this.dock_resizing.take().is_some() {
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
                                                this.dispatch.sync_config(
                                                    this.queue_paused,
                                                    this.max_concurrent_transfers(),
                                                    this.default_conflict_policy,
                                                );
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
                                                    this.retry_all_failed_transfers(cx);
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
                                                    if this.queue.is_empty() {
                                                        this.default_conflict_policy =
                                                            parse_default_conflict_policy(
                                                                &this.prefs.conflict_policy,
                                                            );
                                                        this.dispatch.sync_config(
                                                            this.queue_paused,
                                                            this.max_concurrent_transfers(),
                                                            this.default_conflict_policy,
                                                        );
                                                    }
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Clear Done"),
                                    )
                                })
                                .when(
                                    !self.queue.is_empty()
                                        || self.remote_scans_in_flight > 0
                                        || self.local_scans_in_flight > 0,
                                    |b| {
                                        let has_active = active_count > 0
                                            || self.remote_scans_in_flight > 0
                                            || self.local_scans_in_flight > 0;
                                        let danger_fg: Hsla = if theme.is_ui_dark() {
                                            rgb(0xe06c75).into()
                                        } else {
                                            rgb(0xdc2626).into()
                                        };
                                        b.child(
                                            div()
                                                .id("sftp-q-clear-all")
                                                .px(px(8.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(theme.tab_hover_bg)
                                                .text_size(px(11.0))
                                                .text_color(if has_active {
                                                    danger_fg
                                                } else {
                                                    theme.text_secondary
                                                })
                                                .cursor_pointer()
                                                .hover(|h| h.bg(theme.button_hover_bg))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.clear_all_transfers(cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child(if has_active {
                                                    "Cancel & Clear"
                                                } else {
                                                    "Clear Queue"
                                                }),
                                        )
                                    },
                                )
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

    /// Compact persistent bottom status bar summarizing live SFTP activity (connecting, listing,
    /// scanning, active transfers, or idle item/selection count) with an inline progress bar and
    /// quick cancel button so the full Transfer Queue dock can stay tucked away behind the toolbar.
    pub(super) fn render_status_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        enum ProgressMode {
            Hidden,
            Indeterminate,
            Determinate(f32),
        }

        let theme = self.theme.clone();
        let active_transfers = self.queue_counts.active();
        let failed_count = self.queue_counts.failed;
        let scanning = self.remote_scans_in_flight > 0 || self.local_scans_in_flight > 0;

        let phase = if self.conn_status == ConnectionStatus::Connecting {
            StatusBarPhase::Connecting
        } else if active_transfers > 0 {
            if self.queue_paused {
                StatusBarPhase::Paused
            } else {
                StatusBarPhase::Transferring
            }
        } else if scanning {
            StatusBarPhase::Scanning
        } else if self.remote_loading {
            StatusBarPhase::Listing
        } else {
            StatusBarPhase::Idle
        };

        let (progress_mode, show_cancel, open_queue_on_click) = match phase {
            StatusBarPhase::Connecting => (ProgressMode::Indeterminate, false, false),
            StatusBarPhase::Paused => (ProgressMode::Hidden, true, true),
            StatusBarPhase::Transferring => {
                // Keep the bar smoothly indeterminate while recursive scanning is still
                // discovering more files (so the bar never jumps backward as `total` grows).
                let progress = if scanning {
                    ProgressMode::Indeterminate
                } else {
                    match self.queue_eta_summary() {
                        Some((transferred, total, _, _)) if total > 0 && transferred > 0 => {
                            ProgressMode::Determinate(
                                (transferred as f64 / total as f64).clamp(0.02, 1.0) as f32,
                            )
                        }
                        _ => ProgressMode::Indeterminate,
                    }
                };
                (progress, true, true)
            }
            StatusBarPhase::Scanning => (ProgressMode::Indeterminate, true, true),
            StatusBarPhase::Listing => (ProgressMode::Indeterminate, false, false),
            StatusBarPhase::Idle => (ProgressMode::Hidden, false, false),
        };

        // Throttle rapidly changing active status text (350ms) so high-speed streaming batches
        // stay calm and readable, while always updating immediately on phase transitions or idle
        // selection changes.
        let now = Instant::now();
        let cached_text = {
            let snap = self.status_snapshot.borrow();
            snap.as_ref()
                .filter(|s| {
                    phase != StatusBarPhase::Idle
                        && s.phase == phase
                        && now.saturating_duration_since(s.updated_at) < STATUS_BAR_THROTTLE
                })
                .map(|s| s.text.clone())
        };

        let status_text = if let Some(text) = cached_text {
            text
        } else {
            let fresh = match phase {
                StatusBarPhase::Connecting => format!("{} : Connecting…", self.display_host),
                StatusBarPhase::Paused => {
                    format!("Transfers paused ({active_transfers} remaining)")
                }
                StatusBarPhase::Transferring => {
                    if active_transfers == 1 && !scanning {
                        if let Some(item) = self.queue.iter().rev().find(|i| {
                            matches!(
                                i.status,
                                TransferStatus::Running
                                    | TransferStatus::Queued
                                    | TransferStatus::AwaitingConflict
                            )
                        }) {
                            let name = sanitize_terminal_text(&item.display_name);
                            match item.status {
                                TransferStatus::Running => {
                                    let verb = match item.direction {
                                        TransferDirection::Upload => "Uploading",
                                        TransferDirection::Download => "Downloading",
                                    };
                                    let total_str = item
                                        .total
                                        .map(format_bytes)
                                        .unwrap_or_else(|| "?".to_string());
                                    let speed_str = if item.speed_bps > 1.0 {
                                        format!(" · {}/s", format_bytes(item.speed_bps as u64))
                                    } else {
                                        String::new()
                                    };
                                    format!(
                                        "{name} : {verb} {} / {}{speed_str}",
                                        format_bytes(item.transferred),
                                        total_str
                                    )
                                }
                                TransferStatus::AwaitingConflict => {
                                    format!("{name} : Waiting for conflict decision…")
                                }
                                _ => format!("{name} : Waiting for transfer…"),
                            }
                        } else {
                            "Transferring 1 item…".to_string()
                        }
                    } else {
                        let mut has_up = false;
                        let mut has_down = false;
                        for item in &self.queue {
                            if matches!(
                                item.status,
                                TransferStatus::Running
                                    | TransferStatus::Queued
                                    | TransferStatus::AwaitingConflict
                            ) {
                                match item.direction {
                                    TransferDirection::Upload => has_up = true,
                                    TransferDirection::Download => has_down = true,
                                }
                            }
                        }
                        let verb = match (has_up, has_down) {
                            (true, false) => "Uploading",
                            (false, true) => "Downloading",
                            _ => "Transferring",
                        };
                        match self.queue_eta_summary() {
                            Some((transferred, total, speed_bps, eta_secs)) if total > 0 => {
                                let speed_str = if speed_bps > 1.0 {
                                    format!(" · {}/s", format_bytes(speed_bps as u64))
                                } else {
                                    String::new()
                                };
                                if scanning {
                                    let scan_str = self
                                        .active_scan_label
                                        .as_deref()
                                        .map(|l| format!(" · listing {}", sanitize_terminal_text(l)))
                                        .unwrap_or_else(|| " · listing…".to_string());
                                    format!(
                                        "{verb} — {}{speed_str}{scan_str}",
                                        format_bytes(transferred)
                                    )
                                } else {
                                    let eta_str = eta_secs
                                        .map(|s| format!(" · {}", format_eta_seconds(s)))
                                        .unwrap_or_default();
                                    format!(
                                        "{verb} {active_transfers} items — {} / {}{speed_str}{eta_str}",
                                        format_bytes(transferred),
                                        format_bytes(total)
                                    )
                                }
                            }
                            _ => format!("{verb}…"),
                        }
                    }
                }
                StatusBarPhase::Scanning => match self.active_scan_label.as_deref() {
                    Some(dir) => format!("{} : Listing…", sanitize_terminal_text(dir)),
                    None if self.remote_scans_in_flight > 0 => {
                        "Listing remote folder…".to_string()
                    }
                    None => "Listing local folder…".to_string(),
                },
                StatusBarPhase::Listing => {
                    let dir_label = self
                        .remote_path
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty() && *s != ".")
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| self.display_host.clone());
                    format!("{dir_label} : Listing…")
                }
                StatusBarPhase::Idle => {
                    // Idle summary of the focused pane.
                    let (total_count, sel_count, sel_bytes) = match self.focused_pane {
                        PaneSide::Remote => {
                            let total = self.cached_remote_view.len();
                            let mut count = 0usize;
                            let mut bytes = 0u64;
                            for row in self.cached_remote_view.iter() {
                                if self.remote_selected.contains(&row.entry.name) {
                                    count += 1;
                                    if !row.entry.is_dir {
                                        bytes = bytes.saturating_add(row.entry.size);
                                    }
                                }
                            }
                            (total, count, bytes)
                        }
                        PaneSide::Local => {
                            let total = self.cached_local_view.len();
                            let mut count = 0usize;
                            let mut bytes = 0u64;
                            for row in self.cached_local_view.iter() {
                                if self.local_selected.contains(&row.entry.name) {
                                    count += 1;
                                    if !row.entry.is_dir {
                                        bytes = bytes.saturating_add(row.entry.size);
                                    }
                                }
                            }
                            (total, count, bytes)
                        }
                    };
                    let items_label = if total_count == 1 {
                        "1 item".to_string()
                    } else {
                        format!("{total_count} items")
                    };
                    if sel_count > 0 {
                        if sel_bytes > 0 {
                            format!(
                                "{items_label} · {sel_count} selected ({})",
                                format_bytes(sel_bytes)
                            )
                        } else {
                            format!("{items_label} · {sel_count} selected")
                        }
                    } else {
                        items_label
                    }
                }
            };
            *self.status_snapshot.borrow_mut() = Some(CachedStatusSnapshot {
                phase,
                text: fresh.clone(),
                updated_at: now,
            });
            fresh
        };

        let barber_pole_epoch = self.barber_pole_epoch;
        let track_color = theme.chrome_border;
        let fill_color = theme.accent;
        let danger_color: Hsla = if theme.is_ui_dark() {
            rgb(0xe06c75).into()
        } else {
            rgb(0xdc2626).into()
        };

        let left_el = div()
            .id("sftp-status-text")
            .flex_1()
            .min_w_0()
            .text_size(px(11.0))
            .text_color(theme.text_secondary)
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .when(open_queue_on_click, |el| {
                el.cursor_pointer()
                    .hover(|h| h.text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            if this.dock_open && this.dock_tab == DockTab::Queue {
                                this.dock_open = false;
                            } else {
                                this.dock_open = true;
                                this.dock_tab = DockTab::Queue;
                            }
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
            })
            .child(status_text);

        div()
            .flex_none()
            .h(px(26.0))
            .px(px(12.0))
            .bg(theme.chrome_bg)
            .border_t_1()
            .border_color(theme.chrome_border)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .child(left_el)
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .when(
                        failed_count > 0 && matches!(progress_mode, ProgressMode::Hidden),
                        |right| {
                            right.child(
                                div()
                                    .id("sftp-status-failed-pill")
                                    .px(px(6.0))
                                    .h(px(18.0))
                                    .rounded(px(4.0))
                                    .flex()
                                    .items_center()
                                    .text_size(px(10.5))
                                    .text_color(danger_color)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.tab_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.dock_open = true;
                                            this.dock_tab = DockTab::Queue;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(format!("{failed_count} failed")),
                            )
                        },
                    )
                    .when(show_cancel, |right| {
                        right.child(
                            div()
                                .id("sftp-status-cancel-all")
                                .w(px(16.0))
                                .h(px(16.0))
                                .rounded_full()
                                .border_1()
                                .border_color(theme.text_muted.opacity(0.6))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(10.0))
                                .text_color(theme.text_muted)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.border_color(theme.text_primary)
                                        .text_color(theme.text_primary)
                                        .bg(theme.tab_hover_bg)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.cancel_all_active_transfers(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("×"),
                        )
                    })
                    .when(!matches!(progress_mode, ProgressMode::Hidden), |right| {
                        let ratio_opt = match progress_mode {
                            ProgressMode::Determinate(r) => Some(r),
                            ProgressMode::Indeterminate => None,
                            ProgressMode::Hidden => unreachable!(),
                        };
                        right.child(
                            div()
                                .id("sftp-status-progress")
                                .w(px(148.0))
                                .h(px(7.0))
                                .rounded(px(3.5))
                                .overflow_hidden()
                                .bg(track_color.opacity(0.7))
                                .when(open_queue_on_click, |el| {
                                    el.cursor_pointer().on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.dock_open = !this.dock_open;
                                            if this.dock_open {
                                                this.dock_tab = DockTab::Queue;
                                            }
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                })
                                .child(
                                    canvas(
                                        |bounds, _, _| bounds,
                                        move |bounds, _, window, _| {
                                            let w = f32::from(bounds.size.width);
                                            let h = f32::from(bounds.size.height);
                                            if w <= 0.0 || h <= 0.0 {
                                                return;
                                            }
                                            let x0 = f32::from(bounds.origin.x);
                                            let y0 = f32::from(bounds.origin.y);
                                            window.with_content_mask(
                                                Some(ContentMask { bounds }),
                                                |window| match ratio_opt {
                                                    Some(ratio) => {
                                                        let fill_w = (w * ratio).clamp(6.0, w);
                                                        window.paint_quad(gpui::quad(
                                                            Bounds::new(
                                                                point(px(x0), px(y0)),
                                                                size(px(fill_w), px(h)),
                                                            ),
                                                            px(h * 0.5),
                                                            fill_color,
                                                            px(0.0),
                                                            gpui::transparent_black(),
                                                            gpui::BorderStyle::Solid,
                                                        ));
                                                    }
                                                    None => {
                                                        window.request_animation_frame();
                                                        let phase_px = (barber_pole_epoch
                                                            .elapsed()
                                                            .as_secs_f32()
                                                            * 28.0)
                                                            % 14.0;
                                                        window.paint_quad(fill(
                                                            bounds,
                                                            fill_color.opacity(0.24),
                                                        ));
                                                        let stripe_period = 14.0f32;
                                                        let stripe_w = 6.0f32;
                                                        let skew = h;
                                                        let mut sx =
                                                            x0 - stripe_period - skew + phase_px;
                                                        let end_x = x0 + w + stripe_period;
                                                        while sx < end_x {
                                                            let mut pb = gpui::PathBuilder::fill();
                                                            pb.add_polygon(
                                                                &[
                                                                    point(px(sx + skew), px(y0)),
                                                                    point(
                                                                        px(sx + skew + stripe_w),
                                                                        px(y0),
                                                                    ),
                                                                    point(
                                                                        px(sx + stripe_w),
                                                                        px(y0 + h),
                                                                    ),
                                                                    point(px(sx), px(y0 + h)),
                                                                ],
                                                                true,
                                                            );
                                                            if let Ok(path) = pb.build() {
                                                                window.paint_path(
                                                                    path,
                                                                    fill_color.opacity(0.82),
                                                                );
                                                            }
                                                            sx += stripe_period;
                                                        }
                                                    }
                                                },
                                            );
                                        },
                                    )
                                    .size_full(),
                                ),
                        )
                    }),
            )
            .into_any_element()
    }

}
