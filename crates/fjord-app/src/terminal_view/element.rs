//! Custom GPUI `Element` for batched GPU text shaping, underlines, cursors, and inline images.

use super::*;

pub(super) struct TerminalElement {
    pub(super) view: Entity<TerminalView>,
}

/// Thin wrapper around `ElementInputHandler<TerminalView>` that disables macOS Press-and-Hold
/// accent popovers on held keys so holding navigation/editing keys (e.g. `j`/`k` in `vim`) repeats
/// smoothly, while dead keys (`~`, `´`, `` ` ``, `¨`, `^`) and IME compositions still flow through
/// native `NSTextInputContext`.
struct TerminalInputHandler(ElementInputHandler<TerminalView>);

impl InputHandler for TerminalInputHandler {
    fn selected_text_range(
        &mut self,
        ignore_disabled_input: bool,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<UTF16Selection> {
        self.0
            .selected_text_range(ignore_disabled_input, window, cx)
    }

    fn marked_text_range(&mut self, window: &mut Window, cx: &mut App) -> Option<Range<usize>> {
        self.0.marked_text_range(window, cx)
    }

    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<String> {
        self.0
            .text_for_range(range_utf16, adjusted_range, window, cx)
    }

    fn replace_text_in_range(
        &mut self,
        replacement_range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.0
            .replace_text_in_range(replacement_range, text, window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.0
            .replace_and_mark_text_in_range(range_utf16, new_text, new_selected_range, window, cx);
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut App) {
        self.0.unmark_text(window, cx);
    }

    fn paste(&mut self, item: ClipboardItem, window: &mut Window, cx: &mut App) {
        self.0.paste(item, window, cx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Bounds<Pixels>> {
        self.0.bounds_for_range(range_utf16, window, cx)
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) -> Vec<Bounds<Pixels>> {
        self.0.selection_bounds_for_range(range_utf16, window, cx)
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<usize> {
        self.0.character_index_for_point(point, window, cx)
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.0.set_selected_text_range(range_utf16, window, cx);
    }

    fn element_bounds(&mut self, window: &mut Window, cx: &mut App) -> Option<Bounds<Pixels>> {
        self.0.element_bounds(window, cx)
    }

    fn text_length_utf16(&mut self, window: &mut Window, cx: &mut App) -> Option<usize> {
        self.0.text_length_utf16(window, cx)
    }

    fn apple_press_and_hold_enabled(&mut self) -> bool {
        false
    }

    fn accepts_text_input(&mut self, window: &mut Window, cx: &mut App) -> bool {
        self.0.accepts_text_input(window, cx)
    }

    fn prefers_ime_for_printable_keys(&mut self, window: &mut Window, cx: &mut App) -> bool {
        self.0.prefers_ime_for_printable_keys(window, cx)
    }

    fn text_input_configuration(
        &mut self,
        window: &mut Window,
        cx: &mut App,
    ) -> gpui::TextInputConfiguration {
        self.0.text_input_configuration(window, cx)
    }

    fn text_input_editable_range(
        &mut self,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Range<usize>> {
        self.0.text_input_editable_range(window, cx)
    }
}

pub(super) struct ShapedChunk {
    start_col: usize,
    line: ShapedLine,
    synthetic_bold: bool,
}

struct PaintedImage {
    image: Arc<RenderImage>,
    row: i32,
    col: usize,
    cols: usize,
    rows: usize,
    z_index: i32,
}

pub(super) struct TerminalPrepaint {
    origin: Point<Pixels>,
    cell_width: Pixels,
    line_height: Pixels,
    snapshot: Arc<RenderSnapshot>,
    shaped_rows: Arc<Vec<CachedRow>>,
    images: Vec<PaintedImage>,
}

impl Element for TerminalElement {
    type RequestLayoutState = ();
    type PrepaintState = TerminalPrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let _perf = crate::perf::span("terminal.prepaint");
        let (
            font_size_f32,
            line_height_ratio,
            font_config_hash,
            cached_metrics,
            fonts,
            palette_fg,
            pad_x,
            pad_y,
            focused,
        ) = {
            let view = self.view.read(cx);
            let focused = window.is_window_active() && view.focus_handle.is_focused(window);
            (
                view.font_config.size,
                view.font_config.line_height.clamp(1.0, 1.8),
                hash_font_identity(&view.font_config),
                view.cached_metrics,
                view.cached_fonts.clone(),
                view.theme.terminal_palette.foreground,
                view.theme.terminal_pad_x,
                view.theme.terminal_pad_y,
                focused,
            )
        };

        let scale = window.scale_factor().max(1.0);
        let metrics_key = MetricsKey {
            font_size_bits: font_size_f32.to_bits(),
            line_height_bits: line_height_ratio.to_bits(),
            scale_bits: scale.to_bits(),
            font_config_hash,
        };
        let font_size = px(font_size_f32);

        let (cell_width, line_height, synth_bold) = match cached_metrics {
            Some((key, cw, lh, sb)) if key == metrics_key => (cw, lh, sb),
            _ => {
                let measure_run = TextRun {
                    len: 1,
                    font: fonts[0].clone(),
                    color: rgb_to_hsla(palette_fg),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let shaped_m =
                    window
                        .text_system()
                        .shape_line("M".into(), font_size, &[measure_run], None);
                // Snap cell width to physical device pixels so grid columns never drift onto
                // arbitrary fractional subpixels.
                let cw = snap_px(shaped_m.width.max(px(4.0)), scale).max(px(4.0));
                // Derive natural line height from the font's ascent + descent + native leading,
                // scaled by the user's line_height multiplier and snapped upward to exact physical
                // device pixels so fractional HiDPI scales (125%/150%/175%) have zero horizontal
                // row seams.
                let font_leading = crate::theme::macos_font_leading(&fonts[0].family, font_size_f32);
                let natural_h = (f32::from(shaped_m.ascent)
                    + f32::from(shaped_m.descent).abs()
                    + font_leading)
                    .max(font_size_f32 * 1.15);
                let lh = snap_px_ceil(px(natural_h * line_height_ratio), scale).max(px(10.0));
                // If the chosen font family lacks a distinct Bold face (e.g. Monaco, Andale Mono),
                // synthesize bold by double-striking bold chunks offset by 1 physical pixel.
                let sb = window.text_system().resolve_font(&fonts[0])
                    == window.text_system().resolve_font(&fonts[1]);
                (cw, lh, sb)
            }
        };

        // Snap terminal grid origin to physical device pixels for razor-sharp glyph alignment.
        let origin = point(
            snap_px(bounds.origin.x + px(pad_x), scale),
            snap_px(bounds.origin.y + px(pad_y), scale),
        );
        let inner_w = (f32::from(bounds.size.width) - pad_x * 2.0).max(0.0);
        let inner_h = (f32::from(bounds.size.height) - pad_y * 2.0).max(0.0);

        let cols = ((inner_w / f32::from(cell_width)).floor() as u16).max(2);
        let rows = ((inner_h / f32::from(line_height)).floor() as u16).max(1);
        // Report exact grid-cell physical pixel dimensions so 1px window-drag slack never triggers
        // redundant SIGWINCH/reflow churn and Retina/HiDPI inline images compute true pixel cell sizes.
        let grid_pixel_w = (cols as f32 * f32::from(cell_width) * scale)
            .round()
            .clamp(1.0, u16::MAX as f32) as u16;
        let grid_pixel_h = (rows as f32 * f32::from(line_height) * scale)
            .round()
            .clamp(1.0, u16::MAX as f32) as u16;

        enum FrameLookup {
            Hit(Arc<RenderSnapshot>, Arc<Vec<CachedRow>>),
            Miss {
                revision: u64,
                cursor_blink_visible: bool,
                snapshot: Arc<RenderSnapshot>,
                prev_rows: Option<Arc<Vec<CachedRow>>>,
            },
        }

        let lookup = self.view.update(cx, |view, _| {
            view.cached_metrics = Some((metrics_key, cell_width, line_height, synth_bold));
            view.cell_width = cell_width;
            view.line_height = line_height;
            view.view_origin = bounds.origin;
            view.view_size = bounds.size;
            view.grid_origin = origin;
            view.terminal.set_focused(focused);
            view.terminal.resize(SessionSize::with_pixels(
                cols,
                rows,
                grid_pixel_w,
                grid_pixel_h,
            ));

            let revision = view.terminal.generation();
            let defer_snapshot = view.terminal.is_redraw_deferred();
            let cursor_blink_visible = !view.cursor_blink || !focused || view.cursor_blink_visible;
            if let Some(cached) = &view.cached_frame
                && (cached.generation == revision || defer_snapshot)
                && cached.cols == cols
                && cached.rows == rows
                && cached.metrics_key == metrics_key
                && cached.cursor_blink_visible == cursor_blink_visible
            {
                if !defer_snapshot {
                    view.terminal.acknowledge_wakeup(revision);
                }
                return FrameLookup::Hit(
                    Arc::clone(&cached.snapshot),
                    Arc::clone(&cached.shaped_rows),
                );
            }

            let prev_frame = view.cached_frame.take();
            let (prev_rows, mut snap_buf) = match prev_frame {
                Some(prev) => {
                    let keep_rows = if prev.metrics_key == metrics_key && prev.cols == cols {
                        Some(prev.shaped_rows)
                    } else {
                        None
                    };
                    // Reuse the previous frame's snapshot Vec capacities when uniquely owned
                    // (the common case once the prior frame's paint finished) for zero heap allocs.
                    let reused = Arc::try_unwrap(prev.snapshot).unwrap_or_default();
                    (keep_rows, reused)
                }
                None => (None, RenderSnapshot::default()),
            };
            view.terminal.snapshot_into_with_cursor_visible(
                &view.theme.terminal_palette,
                cursor_blink_visible,
                &mut snap_buf,
            );
            view.display_offset = snap_buf.display_offset;
            view.history_size = snap_buf.history_size;
            FrameLookup::Miss {
                revision,
                cursor_blink_visible,
                snapshot: Arc::new(snap_buf),
                prev_rows,
            }
        });

        let (snapshot, shaped_rows) = match lookup {
            FrameLookup::Hit(snap, rows_cache) => (snap, rows_cache),
            FrameLookup::Miss {
                revision,
                cursor_blink_visible,
                snapshot: snap,
                prev_rows,
            } => {
                // Dirty-row GPU text shaping: reuse cached ShapedLines for unchanged rows in O(1),
                // including rows that shifted vertically during scrolling (by matching `row_hash`
                // across the previous frame's rows), so scrolling 1 line only shapes the 1 new row.
                let empty_chunks = Arc::new(Vec::new());
                let mut next_rows = Vec::with_capacity(snap.rows);
                let mut scratch_text = String::with_capacity(snap.cols);
                let mut scratch_runs = Vec::with_capacity(16);
                let mut prev_by_hash: Option<HashMap<u64, &Arc<Vec<ShapedChunk>>>> = None;

                for row_idx in 0..snap.rows {
                    let row_hash = snap.row_hash(row_idx);
                    if let Some(prev) = prev_rows.as_ref().and_then(|r| r.get(row_idx))
                        && prev.hash == row_hash
                    {
                        next_rows.push(CachedRow {
                            hash: row_hash,
                            chunks: Arc::clone(&prev.chunks),
                        });
                        continue;
                    }

                    let row_cells = snap.row_cells(row_idx);
                    if row_cells.is_empty() {
                        next_rows.push(CachedRow {
                            hash: row_hash,
                            chunks: Arc::clone(&empty_chunks),
                        });
                        continue;
                    }

                    // Scroll-resilient lookup: reuse shaped chunks from any matching row in the
                    // previous frame so scrolling shifts hit cache instead of re-shaping all rows.
                    if let Some(prev_vec) = prev_rows.as_ref() {
                        let map = prev_by_hash.get_or_insert_with(|| {
                            let mut m = HashMap::with_capacity(prev_vec.len());
                            for prev in prev_vec.iter() {
                                if !prev.chunks.is_empty() {
                                    m.entry(prev.hash).or_insert(&prev.chunks);
                                }
                            }
                            m
                        });
                        if let Some(reused) = map.get(&row_hash) {
                            next_rows.push(CachedRow {
                                hash: row_hash,
                                chunks: Arc::clone(reused),
                            });
                            continue;
                        }
                    }

                    let row_attr = snap.row_line_attr(row_idx);
                    let mut row_chunks = Vec::with_capacity(4);
                    shape_row_chunks(
                        row_cells,
                        snap.row_base_index(row_idx),
                        &snap,
                        row_attr,
                        font_size,
                        cell_width,
                        &fonts[0],
                        &fonts[1],
                        &fonts[2],
                        &fonts[3],
                        synth_bold,
                        window,
                        &mut scratch_text,
                        &mut scratch_runs,
                        &mut row_chunks,
                    );
                    next_rows.push(CachedRow {
                        hash: row_hash,
                        chunks: Arc::new(row_chunks),
                    });
                }

                let next_rows = Arc::new(next_rows);
                self.view.update(cx, |view, _| {
                    view.cached_frame = Some(CachedFrame {
                        generation: revision,
                        cols,
                        rows,
                        metrics_key,
                        cursor_blink_visible,
                        snapshot: Arc::clone(&snap),
                        shaped_rows: Arc::clone(&next_rows),
                    });
                });
                (snap, next_rows)
            }
        };

        let painted_images = self.view.update(cx, |view, _| {
            if snapshot.images.is_empty() && view.gpu_images.is_empty() {
                return Vec::new();
            }

            // Release VRAM textures for images evicted or deleted from the terminal store.
            if !view.gpu_images.is_empty() {
                let live_ids: HashSet<u32> = view.terminal.live_image_ids().into_iter().collect();
                let stale_ids: Vec<u32> = view
                    .gpu_images
                    .keys()
                    .copied()
                    .filter(|id| !live_ids.contains(id))
                    .collect();
                for stale_id in stale_ids {
                    if let Some(stale_img) = view.gpu_images.remove(&stale_id) {
                        let _ = window.drop_image(stale_img);
                    }
                }
            }

            let mut out = Vec::with_capacity(snapshot.images.len());
            for pl in &snapshot.images {
                let gpu_img = view
                    .gpu_images
                    .entry(pl.image.id)
                    .or_insert_with(|| {
                        let raw = (*pl.image.bgra).clone();
                        let buf = image::RgbaImage::from_raw(pl.image.width, pl.image.height, raw)
                            .unwrap_or_else(|| image::RgbaImage::new(1, 1));
                        Arc::new(RenderImage::new(vec![image::Frame::new(buf)]))
                    })
                    .clone();
                out.push(PaintedImage {
                    image: gpu_img,
                    row: pl.row,
                    col: pl.col,
                    cols: pl.cols,
                    rows: pl.rows,
                    z_index: pl.z_index,
                });
            }
            out
        });

        TerminalPrepaint {
            origin,
            cell_width,
            line_height,
            snapshot,
            shaped_rows,
            images: painted_images,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let _perf = crate::perf::span("terminal.paint");
        let (
            cursor_color,
            accent_color,
            fg_color,
            bg_color,
            hovered_url,
            search_highlights,
            focus_handle,
            ime_marked_text,
            ime_selected_range,
            ime_font,
            ime_font_size,
            scrollbar_hovered,
            scrollbar_dragging,
            bg_opacity,
        ) = {
            let view = self.view.read(cx);
            let cursor_color = rgb_to_hsla(view.theme.terminal_palette.cursor);
            let accent_color = view.theme.accent;
            let fg_color = rgb_to_hsla(view.theme.terminal_palette.foreground);
            let bg_color = rgb_to_hsla(view.theme.terminal_palette.background);
            let hovered_url = view.hovered_url.clone();
            let focus_handle = view.focus_handle.clone();
            let ime_marked_text = view.ime_marked_text.clone();
            let ime_selected_range = view.ime_selected_range.clone();
            let ime_font = view.cached_fonts[0].clone();
            let ime_font_size = px(view.font_config.size);
            let scrollbar_hovered = view.scrollbar_hovered;
            let scrollbar_dragging = view.scrollbar_dragging.is_some();
            let bg_opacity = view.bg_opacity;
            let highlights = if view.search_open && !view.search_matches.is_empty() {
                let offset = prepaint.snapshot.display_offset as i32;
                let rows = prepaint.snapshot.rows as i32;
                let active_idx = view.search_active_idx;
                let min_line = -offset;
                let max_line = rows - offset;
                // Binary search into sorted matches for O(log M + visible) highlight painting.
                let start_idx = view.search_matches.partition_point(|m| m.line < min_line);
                let mut out = Vec::new();
                for (idx, m) in view.search_matches.iter().enumerate().skip(start_idx) {
                    if m.line >= max_line {
                        break;
                    }
                    let vp_row = (m.line + offset) as usize;
                    out.push((vp_row, m.start_col, m.end_col, idx == active_idx));
                }
                out
            } else {
                Vec::new()
            };
            (
                cursor_color,
                accent_color,
                fg_color,
                bg_color,
                hovered_url,
                highlights,
                focus_handle,
                ime_marked_text,
                ime_selected_range,
                ime_font,
                ime_font_size,
                scrollbar_hovered,
                scrollbar_dragging,
                bg_opacity,
            )
        };

        // Register IME / dead-key input handler for the focused terminal.
        window.handle_input(
            &focus_handle,
            TerminalInputHandler(ElementInputHandler::new(bounds, self.view.clone())),
            cx,
        );
        let scale = window.scale_factor().max(1.0);
        let origin = prepaint.origin;
        let cell_w = prepaint.cell_width;
        let line_h = prepaint.line_height;
        let grid_clip_bounds = Bounds::new(
            origin,
            size(
                cell_w * prepaint.snapshot.cols as f32,
                line_h * prepaint.snapshot.rows as f32,
            ),
        )
        .intersect(&bounds);

        // Paint base terminal background (with optional translucency for live background mods).
        window.paint_quad(fill(
            bounds,
            rgb_to_hsla(prepaint.snapshot.background).opacity(bg_opacity),
        ));

        // Paint coalesced cell background rectangles (ANSI backgrounds & selection).
        let grid_right = origin.x + cell_w * prepaint.snapshot.cols as f32;
        for rect in &prepaint.snapshot.bg_rects {
            let col_mult = if prepaint.snapshot.row_line_attr(rect.row) != LineWidthAttr::Single {
                2.0
            } else {
                1.0
            };
            let x = origin.x + cell_w * (rect.start_col as f32 * col_mult);
            if x >= grid_right {
                continue;
            }
            let y = origin.y + line_h * rect.row as f32;
            let width = (cell_w * (rect.col_span as f32 * col_mult)).min(grid_right - x);
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(width, line_h)),
                rgb_to_hsla(rect.color),
            ));
        }

        // Paint translucent highlight pills for matched Output Trigger rules.
        for rect in &prepaint.snapshot.trigger_highlights {
            let x = origin.x + cell_w * rect.start_col as f32;
            let y = origin.y + line_h * rect.row as f32;
            let width = cell_w * rect.col_span as f32;
            let color = rgb_to_hsla(rect.color);
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(width, line_h)),
                color.opacity(0.28),
            ));
            window.paint_quad(quad(
                Bounds::new(point(x, y), size(width, line_h)),
                Corners::all(px(2.0)),
                transparent_black(),
                Edges::all(px(1.0)),
                color.opacity(0.65),
                BorderStyle::default(),
            ));
        }

        // Paint scrollback search highlights behind text glyphs.
        for (row, start_col, end_col, is_active) in search_highlights {
            let x = origin.x + cell_w * start_col as f32;
            let y = origin.y + line_h * row as f32;
            let width = cell_w * end_col.saturating_sub(start_col).max(1) as f32;
            let bg: gpui::Hsla = if is_active {
                rgba(0xfacc1599).into()
            } else {
                rgba(0xe0d56144).into()
            };
            window.paint_quad(fill(Bounds::new(point(x, y), size(width, line_h)), bg));
            if is_active {
                window.paint_quad(quad(
                    Bounds::new(point(x, y), size(width, line_h)),
                    Corners::default(),
                    transparent_black(),
                    Edges::all(px(1.0)),
                    gpui::Hsla::from(rgb(0xfacc15)),
                    BorderStyle::default(),
                ));
            }
        }

        let cursor_color = prepaint
            .snapshot
            .cursor_color
            .map(rgb_to_hsla)
            .unwrap_or(cursor_color);

        // Paint cursor beneath text when filled block, or on top for beam/underline/hollow.
        let cursor = prepaint.snapshot.cursor;
        if let Some(cursor) = cursor
            && cursor.focused
            && cursor.visible
            && cursor.shape == TermCursorShape::Block
        {
            let col_mult = if prepaint.snapshot.row_line_attr(cursor.row) != LineWidthAttr::Single {
                2.0
            } else {
                1.0
            };
            let cell_span = if cursor.wide { 2.0 } else { 1.0 };
            let x = origin.x + cell_w * (cursor.col as f32 * col_mult);
            let y = origin.y + line_h * cursor.row as f32;
            if x < grid_right {
                let cw = (cell_w * col_mult * cell_span).min(grid_right - x);
                window.paint_quad(fill(Bounds::new(point(x, y), size(cw, line_h)), cursor_color));
            }
        }

        // Paint inline terminal images with z_index < 0 behind text glyphs (clipped to grid).
        for img in prepaint.images.iter().filter(|i| i.z_index < 0) {
            let x = origin.x + cell_w * img.col as f32;
            let y = origin.y + line_h * img.row as f32;
            let img_bounds = Bounds::new(
                point(x, y),
                size(cell_w * img.cols as f32, line_h * img.rows as f32),
            );
            let _ = window.paint_image(
                grid_clip_bounds,
                img_bounds,
                Corners::default(),
                Arc::clone(&img.image),
                0,
                false,
            );
        }

        // Paint shaped text runs from per-row cache (with VT100 double-width/double-height support).
        let synth_bold_dx = px(1.0 / scale);
        let grid_w = cell_w * prepaint.snapshot.cols as f32;
        for (row_idx, cached_row) in prepaint.shaped_rows.iter().enumerate() {
            if cached_row.chunks.is_empty() {
                continue;
            }
            let y = origin.y + line_h * row_idx as f32;
            let row_attr = prepaint.snapshot.row_line_attr(row_idx);
            match row_attr {
                LineWidthAttr::Single => {
                    for chunk in cached_row.chunks.iter() {
                        let x = origin.x + cell_w * chunk.start_col as f32;
                        let _ = chunk
                            .line
                            .paint(point(x, y), line_h, TextAlign::Left, None, window, cx);
                        if chunk.synthetic_bold {
                            let _ = chunk.line.paint(
                                point(x + synth_bold_dx, y),
                                line_h,
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                        }
                    }
                }
                LineWidthAttr::DoubleWidth => {
                    let row_clip = Bounds::new(point(origin.x, y), size(grid_w, line_h))
                        .intersect(&grid_clip_bounds);
                    window.with_content_mask(Some(ContentMask { bounds: row_clip }), |window| {
                        for chunk in cached_row.chunks.iter() {
                            let x = origin.x + cell_w * (chunk.start_col as f32 * 2.0);
                            if x >= grid_right {
                                break;
                            }
                            let _ = chunk
                                .line
                                .paint(point(x, y), line_h, TextAlign::Left, None, window, cx);
                            if chunk.synthetic_bold {
                                let _ = chunk.line.paint(
                                    point(x + synth_bold_dx, y),
                                    line_h,
                                    TextAlign::Left,
                                    None,
                                    window,
                                    cx,
                                );
                            }
                        }
                    });
                }
                LineWidthAttr::DoubleHeightTop | LineWidthAttr::DoubleHeightBottom => {
                    let row_clip = Bounds::new(point(origin.x, y), size(grid_w, line_h))
                        .intersect(&grid_clip_bounds);
                    let paint_y = if row_attr == LineWidthAttr::DoubleHeightTop {
                        y
                    } else {
                        y - line_h
                    };
                    let double_h = line_h * 2.0;
                    window.with_content_mask(Some(ContentMask { bounds: row_clip }), |window| {
                        for chunk in cached_row.chunks.iter() {
                            let x = origin.x + cell_w * (chunk.start_col as f32 * 2.0);
                            if x >= grid_right {
                                break;
                            }
                            let _ = chunk.line.paint(
                                point(x, paint_y),
                                double_h,
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                            if chunk.synthetic_bold {
                                let _ = chunk.line.paint(
                                    point(x + synth_bold_dx, paint_y),
                                    double_h,
                                    TextAlign::Left,
                                    None,
                                    window,
                                    cx,
                                );
                            }
                        }
                    });
                }
            }
        }

        // Paint pixel-snapped GPU vector box-drawing & block elements (`U+2500..=U+259F`).
        for row_idx in 0..prepaint.snapshot.rows {
            let row_cells = prepaint.snapshot.row_cells(row_idx);
            if row_cells.is_empty() {
                continue;
            }
            let row_attr = prepaint.snapshot.row_line_attr(row_idx);
            let y = origin.y + line_h * row_idx as f32;
            let (col_mult, eff_cw, eff_y, eff_lh) = match row_attr {
                LineWidthAttr::Single => (1.0f32, cell_w, y, line_h),
                LineWidthAttr::DoubleWidth => (2.0f32, cell_w * 2.0, y, line_h),
                LineWidthAttr::DoubleHeightTop => (2.0f32, cell_w * 2.0, y, line_h * 2.0),
                LineWidthAttr::DoubleHeightBottom => {
                    (2.0f32, cell_w * 2.0, y - line_h, line_h * 2.0)
                }
            };
            let paint_row_boxes = |window: &mut Window| {
                for cell in row_cells {
                    if !cell.ch.is_ascii()
                        && !cell.has_zerowidth()
                        && is_gpu_box_char(cell.ch)
                    {
                        let x = origin.x + cell_w * (cell.col_usize() as f32 * col_mult);
                        if x >= grid_right {
                            break;
                        }
                        paint_box_or_block_char(
                            cell.ch,
                            x,
                            eff_y,
                            eff_cw,
                            eff_lh,
                            scale,
                            rgb_to_hsla(cell.fg),
                            window,
                        );
                    }
                }
            };
            if row_attr == LineWidthAttr::Single {
                paint_row_boxes(window);
            } else {
                let row_clip = Bounds::new(point(origin.x, y), size(grid_w, line_h))
                    .intersect(&grid_clip_bounds);
                window.with_content_mask(Some(ContentMask { bounds: row_clip }), paint_row_boxes);
            }
        }

        // Paint styled underlines (single, double, curly undercurl, dotted, dashed + CSI 58 color).
        for span in &prepaint.snapshot.underline_spans {
            let col_mult = if prepaint.snapshot.row_line_attr(span.row) != LineWidthAttr::Single {
                2.0
            } else {
                1.0
            };
            paint_underline_span(span, origin, cell_w * col_mult, line_h, scale, window);
        }

        // Paint inline terminal images with z_index >= 0 above text glyphs (clipped to grid).
        for img in prepaint.images.iter().filter(|i| i.z_index >= 0) {
            let x = origin.x + cell_w * img.col as f32;
            let y = origin.y + line_h * img.row as f32;
            let img_bounds = Bounds::new(
                point(x, y),
                size(cell_w * img.cols as f32, line_h * img.rows as f32),
            );
            let _ = window.paint_image(
                grid_clip_bounds,
                img_bounds,
                Corners::default(),
                Arc::clone(&img.image),
                0,
                false,
            );
        }

        // Paint accent underline beneath a Cmd/Ctrl-hovered URL (across all wrapped spans).
        if let Some(link) = hovered_url {
            if link.spans.is_empty() {
                let x = origin.x + cell_w * link.start_col as f32;
                let y = origin.y + line_h * (link.row as f32 + 1.0) - px(2.0);
                let width = cell_w * link.end_col.saturating_sub(link.start_col).max(1) as f32;
                window.paint_quad(fill(
                    Bounds::new(point(x, y), size(width, px(1.5))),
                    accent_color,
                ));
            } else {
                for &(span_row, span_start, span_end) in &link.spans {
                    let x = origin.x + cell_w * span_start as f32;
                    let y = origin.y + line_h * (span_row as f32 + 1.0) - px(2.0);
                    let width = cell_w * span_end.saturating_sub(span_start).max(1) as f32;
                    window.paint_quad(fill(
                        Bounds::new(point(x, y), size(width, px(1.5))),
                        accent_color,
                    ));
                }
            }
        }

        // Paint non-block or unfocused cursor overlay, update IME anchor bounds, and paint IME preedit.
        if let Some(cursor) = cursor {
            let col_mult = if prepaint.snapshot.row_line_attr(cursor.row) != LineWidthAttr::Single {
                2.0
            } else {
                1.0
            };
            let cell_span = if cursor.wide { 2.0 } else { 1.0 };
            let x = origin.x + cell_w * (cursor.col as f32 * col_mult);
            let y = origin.y + line_h * cursor.row as f32;
            let cursor_w = (cell_w * col_mult * cell_span).min((grid_right - x).max(cell_w));
            let cursor_bounds = Bounds::new(point(x, y), size(cursor_w, line_h));
            self.view.update(cx, |view, _| {
                view.last_cursor_bounds = cursor_bounds;
            });

            match cursor.shape {
                TermCursorShape::Block if !cursor.focused => {
                    window.paint_quad(quad(
                        cursor_bounds,
                        Corners::default(),
                        transparent_black(),
                        Edges::all(px(1.0)),
                        cursor_color,
                        BorderStyle::default(),
                    ));
                }
                TermCursorShape::HollowBlock => {
                    window.paint_quad(quad(
                        cursor_bounds,
                        Corners::default(),
                        transparent_black(),
                        Edges::all(px(1.0)),
                        cursor_color,
                        BorderStyle::default(),
                    ));
                }
                TermCursorShape::Beam if cursor.visible => {
                    window.paint_quad(fill(
                        Bounds::new(point(x, y), size(px(2.0), line_h)),
                        cursor_color,
                    ));
                }
                TermCursorShape::Underline if cursor.visible => {
                    window.paint_quad(fill(
                        Bounds::new(point(x, y + line_h - px(2.0)), size(cursor_w, px(2.0))),
                        cursor_color,
                    ));
                }
                TermCursorShape::Block
                | TermCursorShape::Beam
                | TermCursorShape::Underline
                | TermCursorShape::Hidden => {}
            }

            // Inline underlined IME / dead-key composition preview right over the active cursor.
            if let Some(ref preedit) = ime_marked_text
                && !preedit.is_empty()
            {
                let run = TextRun {
                    len: preedit.len(),
                    font: ime_font,
                    color: fg_color,
                    background_color: Some(bg_color),
                    underline: Some(UnderlineStyle {
                        thickness: px(1.5),
                        color: Some(accent_color),
                        wavy: false,
                    }),
                    strikethrough: None,
                };
                let shaped = window
                    .text_system()
                    .shape_line(SharedString::from(preedit.clone()), ime_font_size, &[run], None);
                let pill_w = shaped.width.max(cell_w);
                let max_x = (bounds.origin.x + bounds.size.width - pill_w - px(2.0)).max(origin.x);
                let ime_x = snap_px(x.min(max_x), scale);
                window.paint_quad(fill(
                    Bounds::new(point(ime_x, y), size(pill_w, line_h)),
                    bg_color,
                ));
                let sel_utf8 = ime_selected_range
                    .as_ref()
                    .map(|r| utf16_range_to_utf8(preedit, r.clone()).0);
                if let Some(ref range) = sel_utf8
                    && range.start < range.end
                {
                    let sx = shaped.x_for_index(range.start);
                    let ex = shaped.x_for_index(range.end);
                    let sw = (ex - sx).max(px(2.0));
                    window.paint_quad(fill(
                        Bounds::new(point(ime_x + sx, y), size(sw, line_h)),
                        accent_color.opacity(0.28),
                    ));
                }
                let _ = shaped.paint(point(ime_x, y), line_h, TextAlign::Left, None, window, cx);
                let caret_offset_x = sel_utf8
                    .map(|r| shaped.x_for_index(r.end))
                    .unwrap_or(shaped.width);
                let caret_x = snap_px(ime_x + caret_offset_x, scale);
                window.paint_quad(fill(
                    Bounds::new(point(caret_x, y), size(px(2.0), line_h)),
                    cursor_color,
                ));
            }
        }

        // Paint draggable vertical scrollbar along the right edge whenever scrollback exists.
        if let Some(sb) = compute_scrollbar_metrics(
            f32::from(bounds.size.height),
            prepaint.snapshot.rows,
            prepaint.snapshot.history_size,
            prepaint.snapshot.display_offset,
        ) {
            let bg_rgb = prepaint.snapshot.background;
            let dark_term =
                (u16::from(bg_rgb.r) + u16::from(bg_rgb.g) + u16::from(bg_rgb.b)) < 384;
            let active = scrollbar_hovered || scrollbar_dragging;
            if active {
                let track_color: gpui::Hsla = if dark_term {
                    rgba(0xffffff14).into()
                } else {
                    rgba(0x00000010).into()
                };
                window.paint_quad(fill(
                    Bounds::new(
                        point(
                            bounds.origin.x + bounds.size.width - px(SCROLLBAR_HIT_WIDTH),
                            bounds.origin.y,
                        ),
                        size(px(SCROLLBAR_HIT_WIDTH), bounds.size.height),
                    ),
                    track_color,
                ));
            }
            let thumb_w = if active { 8.0 } else { 6.0 };
            let right_inset = 3.0;
            let thumb_x =
                bounds.origin.x + bounds.size.width - px(thumb_w + right_inset);
            let thumb_y = bounds.origin.y + px(sb.thumb_top);
            let thumb_color: gpui::Hsla = match (dark_term, scrollbar_dragging, scrollbar_hovered) {
                (true, true, _) => rgba(0xffffffb8).into(),
                (true, false, true) => rgba(0xffffff82).into(),
                (true, false, false) => rgba(0xffffff4a).into(),
                (false, true, _) => rgba(0x0000009e).into(),
                (false, false, true) => rgba(0x0000006b).into(),
                (false, false, false) => rgba(0x00000038).into(),
            };
            window.paint_quad(quad(
                Bounds::new(point(thumb_x, thumb_y), size(px(thumb_w), px(sb.thumb_h))),
                Corners::all(px(thumb_w * 0.5)),
                thumb_color,
                Edges::all(px(0.0)),
                transparent_black(),
                BorderStyle::default(),
            ));
        }
    }
}

fn paint_underline_span(
    span: &UnderlineSpan,
    origin: Point<Pixels>,
    cell_w: Pixels,
    line_h: Pixels,
    scale: f32,
    window: &mut Window,
) {
    let x0 = f32::from(snap_px(origin.x + cell_w * span.start_col as f32, scale));
    let width = f32::from(snap_px(cell_w * span.col_span as f32, scale)).max(1.0);
    let y_bottom = f32::from(snap_px(origin.y + line_h * (span.row as f32 + 1.0), scale));
    let thickness = f32::from(snap_px(px(1.0), scale)).max(1.0 / scale.max(1.0));
    let color = rgb_to_hsla(span.color);

    match span.kind {
        UnderlineKind::Single => {
            let y = snap_px(px(y_bottom - 2.0), scale);
            window.paint_quad(fill(
                Bounds::new(point(px(x0), y), size(px(width), px(thickness))),
                color,
            ));
        }
        UnderlineKind::Double => {
            let y1 = snap_px(px(y_bottom - 3.5), scale);
            let y2 = snap_px(px(y_bottom - 1.5), scale);
            window.paint_quad(fill(
                Bounds::new(point(px(x0), y1), size(px(width), px(thickness))),
                color,
            ));
            window.paint_quad(fill(
                Bounds::new(point(px(x0), y2), size(px(width), px(thickness))),
                color,
            ));
        }
        UnderlineKind::Dotted => {
            let y = snap_px(px(y_bottom - 2.0), scale);
            let mut x = x0;
            let x_end = x0 + width;
            while x < x_end {
                let seg = (x_end - x).min(2.0);
                window.paint_quad(fill(
                    Bounds::new(point(px(x), y), size(px(seg), px(thickness))),
                    color,
                ));
                x += 4.0;
            }
        }
        UnderlineKind::Dashed => {
            let y = snap_px(px(y_bottom - 2.0), scale);
            let mut x = x0;
            let x_end = x0 + width;
            while x < x_end {
                let seg = (x_end - x).min(4.0);
                window.paint_quad(fill(
                    Bounds::new(point(px(x), y), size(px(seg), px(thickness))),
                    color,
                ));
                x += 7.0;
            }
        }
        UnderlineKind::Curly => {
            let y_mid = y_bottom - 2.0;
            let amp = 1.4f32;
            let half_wave = 3.0f32;
            let x_end = x0 + width;
            let mut builder = PathBuilder::stroke(px(1.2));
            builder.move_to(point(px(x0), px(y_mid)));
            let mut x = x0;
            let mut up = true;
            while x < x_end {
                let next_x = (x + half_wave).min(x_end);
                let mid_x = (x + next_x) * 0.5;
                let peak_y = if up { y_mid - amp } else { y_mid + amp };
                builder.line_to(point(px(mid_x), px(peak_y)));
                builder.line_to(point(px(next_x), px(y_mid)));
                x = next_x;
                up = !up;
            }
            if let Ok(path) = builder.build() {
                window.paint_path(path, color);
            }
        }
    }
}

pub(super) fn build_font_variants(cfg: &TerminalFontConfig) -> [Font; 4] {
    let base_weight = parse_font_weight(&cfg.weight);
    let bold_weight = bold_weight_for(base_weight);
    let features = if cfg.ligatures {
        FontFeatures::default()
    } else {
        FontFeatures::disable_ligatures()
    };
    [
        make_font(&cfg.family, base_weight, false, features.clone()),
        make_font(&cfg.family, bold_weight, false, features.clone()),
        make_font(&cfg.family, base_weight, true, features.clone()),
        make_font(&cfg.family, bold_weight, true, features),
    ]
}

fn make_font(
    family: &SharedString,
    weight: FontWeight,
    italic: bool,
    features: FontFeatures,
) -> Font {
    Font {
        family: family.clone(),
        features,
        fallbacks: None,
        weight,
        style: if italic {
            FontStyle::Italic
        } else {
            FontStyle::Normal
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn shape_row_chunks(
    cells: &[RenderCell],
    row_base_idx: usize,
    snapshot: &RenderSnapshot,
    row_attr: LineWidthAttr,
    font_size: Pixels,
    cell_width: Pixels,
    regular_font: &Font,
    bold_font: &Font,
    italic_font: &Font,
    bold_italic_font: &Font,
    synth_bold: bool,
    window: &mut Window,
    text: &mut String,
    runs: &mut Vec<TextRun>,
    out: &mut Vec<ShapedChunk>,
) {
    let eff_font_size = match row_attr {
        LineWidthAttr::DoubleHeightTop | LineWidthAttr::DoubleHeightBottom => font_size * 2.0,
        LineWidthAttr::Single | LineWidthAttr::DoubleWidth => font_size,
    };
    let eff_cell_width = match row_attr {
        LineWidthAttr::Single => cell_width,
        LineWidthAttr::DoubleWidth
        | LineWidthAttr::DoubleHeightTop
        | LineWidthAttr::DoubleHeightBottom => cell_width * 2.0,
    };

    let mut i = 0;
    while i < cells.len() {
        // Skip box-drawing and block-element cells painted directly by the GPU vector renderer.
        if !cells[i].ch.is_ascii()
            && !cells[i].has_zerowidth()
            && is_gpu_box_char(cells[i].ch)
        {
            i += 1;
            continue;
        }
        let start_col = cells[i].col_usize();
        let chunk_bold = cells[i].bold();
        let mut expected_col = start_col;
        text.clear();
        runs.clear();
        let mut is_isolated_cluster = false;

        while i < cells.len() {
            let cell = cells[i];
            if !cell.ch.is_ascii() && !cell.has_zerowidth() && is_gpu_box_char(cell.ch) {
                break;
            }
            let cell_col = cell.col_usize();
            let cell_wide = cell.wide();
            let cell_has_zw = cell.has_zerowidth();
            // Break into a new grid-aligned chunk when there is a column gap, bold transition under
            // synthetic bold, wide glyph, or multi-codepoint combining cluster (NFD diacritics /
            // emoji variation selectors).
            if cell_col != expected_col || (synth_bold && cell.bold() != chunk_bold) {
                break;
            }
            if (cell_wide || cell_has_zw) && !text.is_empty() {
                break;
            }

            let mut cluster_len = cell.ch.len_utf8();
            text.push(cell.ch);
            if cell_has_zw
                && let Some(zw) = snapshot.zerowidth_for_cell(row_base_idx + i)
            {
                text.push_str(zw);
                cluster_len += zw.len();
            }

            let fg = rgb_to_hsla(cell.fg);
            let font = match (cell.bold(), cell.italic()) {
                (false, false) => regular_font,
                (true, false) => bold_font,
                (false, true) => italic_font,
                (true, true) => bold_italic_font,
            };
            let strikethrough = cell.strikethrough().then_some(StrikethroughStyle {
                color: Some(fg),
                thickness: px(1.0),
            });

            if let Some(last) = runs.last_mut() {
                if last.color == fg
                    && last.font.weight == font.weight
                    && last.font.style == font.style
                    && last.strikethrough == strikethrough
                {
                    last.len += cluster_len;
                } else {
                    runs.push(TextRun {
                        len: cluster_len,
                        font: font.clone(),
                        color: fg,
                        background_color: None,
                        underline: None,
                        strikethrough,
                    });
                }
            } else {
                runs.push(TextRun {
                    len: cluster_len,
                    font: font.clone(),
                    color: fg,
                    background_color: None,
                    underline: None,
                    strikethrough,
                });
            }

            expected_col = cell_col + if cell_wide { 2 } else { 1 };
            i += 1;

            // Isolate wide glyphs and combining clusters so the shaper renders them naturally
            // without forcing per-codepoint advances, while the next cell snaps to `expected_col`.
            if cell_wide || cell_has_zw {
                is_isolated_cluster = true;
                break;
            }
        }

        if !text.is_empty() {
            // Lock single-width runs to exact pixel-snapped cell widths so every glyph aligns
            // crisply to the monospace grid without horizontal drift.
            let force_width = if is_isolated_cluster {
                None
            } else {
                Some(eff_cell_width)
            };
            let shaped =
                window
                    .text_system()
                    .shape_line(text.clone().into(), eff_font_size, runs, force_width);
            out.push(ShapedChunk {
                start_col,
                line: shaped,
                synthetic_bold: synth_bold && chunk_bold,
            });
        }
    }
}

