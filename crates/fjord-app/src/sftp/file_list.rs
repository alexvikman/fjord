//! High-performance GPU-painted virtual file list view for SFTP Remote & Local panes.
//!
//! Renders visible rows directly via a single `canvas` element with a long-lived
//! `ShapedLine` cache, zero per-row Taffy layout nodes, zero per-row hitboxes, and
//! isolated per-pane GPUI `Entity` caching so scrolling one pane never re-renders the other.

use super::*;
use std::ops::Range;

pub(super) const ROW_HEIGHT: f32 = 22.0;
pub(super) const LIST_PAD_Y: f32 = 6.0;
const ROW_OUTER_PAD_X: f32 = 6.0;
const ROW_INNER_PAD_X: f32 = 6.0;
const ROW_PILL_HEIGHT: f32 = 21.0;
const COL_GAP: f32 = 8.0;
const ICON_W: f32 = 16.0;
const ICON_H: f32 = 16.0;
const ICON_GAP: f32 = 6.0;
const OS_ICON_CACHE_CAP: usize = 256;
const OS_ICON_RASTER_PX: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum OsIconKey {
    Folder,
    Ext(String),
    GenericFile,
}

fn lookup_os_file_icon(is_dir: bool, name: &str) -> Option<Arc<gpui::RenderImage>> {
    thread_local! {
        static OS_ICON_CACHE: RefCell<HashMap<OsIconKey, Option<Arc<gpui::RenderImage>>>> =
            RefCell::new(HashMap::new());
    }
    let key = if is_dir {
        OsIconKey::Folder
    } else {
        match Path::new(name).extension().and_then(|e| e.to_str()) {
            Some(ext) if !ext.is_empty() && ext.len() <= 16 => {
                OsIconKey::Ext(ext.to_ascii_lowercase())
            }
            _ => OsIconKey::GenericFile,
        }
    };
    OS_ICON_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        if map.len() >= OS_ICON_CACHE_CAP {
            map.clear();
        }
        let ext_opt = match &key {
            OsIconKey::Ext(e) => Some(e.as_str()),
            OsIconKey::Folder | OsIconKey::GenericFile => None,
        };
        let img = native_menu::os_file_type_icon_bgra(is_dir, ext_opt, OS_ICON_RASTER_PX).and_then(
            |(w, h, bgra)| {
                let buf = image::RgbaImage::from_raw(w, h, bgra)?;
                Some(Arc::new(gpui::RenderImage::new(vec![image::Frame::new(buf)])))
            },
        );
        map.insert(key, img.clone());
        img
    })
}
const SIZE_COL_W: f32 = 74.0;
const DATE_COL_W_ISO: f32 = 118.0;
const DATE_COL_W_READABLE: f32 = 144.0;
const DATE_PAD_L: f32 = 8.0;
const KIND_COL_W: f32 = 106.0;
const PERMS_COL_W: f32 = 72.0;
const MAX_SHAPED_CACHE_ENTRIES: usize = 4_096;

#[derive(Debug, Clone)]
struct MarqueeDragState {
    anchor_x: f32,
    anchor_content_y: f32,
    current_x: f32,
    current_y: f32,
    active: bool,
    additive: bool,
    base_selection: HashSet<String>,
}

const MARQUEE_THRESHOLD_PX: f32 = 3.0;

#[derive(Debug, Default)]
struct FileListScrollState {
    scroll_y: f32,
    viewport_h: f32,
    viewport_w: f32,
    origin: Point<Pixels>,
    last_count: usize,
    pending_scroll_to: Option<usize>,
    pending_scroll_since: Option<Instant>,
    scroll_events_since_paint: u32,
    last_scroll_at: Option<Instant>,
    scrollbar_hovered: bool,
    scrollbar_dragging: Option<f32>,
    marquee: Option<MarqueeDragState>,
    /// Right edge of each painted visible filename (in viewport-local X coordinates) so dragging
    /// in the blank gap between filename text and metadata columns starts a marquee selection.
    row_name_right: HashMap<usize, f32>,
    meta_left_local_x: f32,
}

const SCROLLBAR_HIT_W: f32 = 14.0;
const SCROLLBAR_PAD_Y: f32 = 4.0;
const SCROLLBAR_MIN_THUMB_H: f32 = 24.0;

#[derive(Debug, Clone, Copy, PartialEq)]
struct ListScrollbarMetrics {
    track_top: f32,
    track_h: f32,
    thumb_top: f32,
    thumb_h: f32,
    max_scroll: f32,
}

fn compute_list_scrollbar(
    row_count: usize,
    scroll_y: f32,
    viewport_h: f32,
) -> Option<ListScrollbarMetrics> {
    let total_h = LIST_PAD_Y * 2.0 + row_count as f32 * ROW_HEIGHT;
    if total_h <= viewport_h + 1.0 {
        return None;
    }
    let track_h = (viewport_h - SCROLLBAR_PAD_Y * 2.0).max(0.0);
    if track_h <= 12.0 {
        return None;
    }
    let max_scroll = (total_h - viewport_h).max(1.0);
    let thumb_h = ((viewport_h / total_h) * track_h).clamp(SCROLLBAR_MIN_THUMB_H, track_h);
    let ratio = (scroll_y / max_scroll).clamp(0.0, 1.0);
    let thumb_top = SCROLLBAR_PAD_Y + ratio * (track_h - thumb_h);
    Some(ListScrollbarMetrics {
        track_top: SCROLLBAR_PAD_Y,
        track_h,
        thumb_top,
        thumb_h,
        max_scroll,
    })
}

fn list_scroll_for_thumb_top(metrics: ListScrollbarMetrics, target_top: f32) -> f32 {
    let travel = (metrics.track_h - metrics.thumb_h).max(1.0);
    let ratio = ((target_top - metrics.track_top) / travel).clamp(0.0, 1.0);
    ratio * metrics.max_scroll
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShapeCacheEpoch {
    view_gen: u64,
    date_is_iso: bool,
    name_max_w_i32: i32,
    kind_max_w_i32: i32,
    ui_font: SharedString,
    mono_font: SharedString,
    file_fg: [u32; 4],
    meta_fg: [u32; 4],
    accent_fg: [u32; 4],
    accent_meta_fg: [u32; 4],
}

#[inline]
fn hsla_bits(c: Hsla) -> [u32; 4] {
    [c.h.to_bits(), c.s.to_bits(), c.l.to_bits(), c.a.to_bits()]
}

#[derive(Default)]
struct FileListShapeCache {
    epoch: Option<ShapeCacheEpoch>,
    ellipsis_w_name: f32,
    ellipsis_w_kind: f32,
    names: HashMap<(usize, bool), ShapedLine>,
    row_meta: HashMap<(usize, u8, bool), ShapedLine>,
    meta: HashMap<(SharedString, u8, bool), ShapedLine>,
}

impl FileListShapeCache {
    fn sync_epoch(
        &mut self,
        next: ShapeCacheEpoch,
        ui_font: &Font,
        window: &mut Window,
    ) {
        if self.epoch.as_ref() == Some(&next) {
            return;
        }
        self.names.clear();
        self.row_meta.clear();
        self.meta.clear();
        let ellipsis = SharedString::from("…");
        let name_run = TextRun {
            len: ellipsis.len(),
            font: ui_font.clone(),
            color: gpui::white(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let e_name = window
            .text_system()
            .shape_line(ellipsis.clone(), px(12.5), std::slice::from_ref(&name_run), None);
        let e_kind = window
            .text_system()
            .shape_line(ellipsis, px(11.5), &[name_run], None);
        self.ellipsis_w_name = f32::from(e_name.width);
        self.ellipsis_w_kind = f32::from(e_kind.width);
        self.epoch = Some(next);
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_shape_name(
        &mut self,
        idx: usize,
        active_sel: bool,
        make_text: impl FnOnce() -> SharedString,
        max_w: f32,
        font: &Font,
        color: Hsla,
        window: &mut Window,
        hits: &mut u32,
        misses: &mut u32,
    ) -> &ShapedLine {
        if self.names.len() >= MAX_SHAPED_CACHE_ENTRIES && !self.names.contains_key(&(idx, active_sel)) {
            self.names.clear();
        }
        let ellipsis_w = self.ellipsis_w_name;
        if self.names.contains_key(&(idx, active_sel)) {
            *hits += 1;
        } else {
            *misses += 1;
        }
        self.names.entry((idx, active_sel)).or_insert_with(|| {
            let text = make_text();
            shape_truncated_line(&text, max_w, ellipsis_w, px(12.5), font, color, window)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_shape_row_meta(
        &mut self,
        idx: usize,
        col_kind: u8,
        active_sel: bool,
        make_text: impl FnOnce() -> SharedString,
        font_size: Pixels,
        font: &Font,
        color: Hsla,
        window: &mut Window,
        hits: &mut u32,
        misses: &mut u32,
    ) -> &ShapedLine {
        let key = (idx, col_kind, active_sel);
        if self.row_meta.len() >= MAX_SHAPED_CACHE_ENTRIES && !self.row_meta.contains_key(&key) {
            self.row_meta.clear();
        }
        if self.row_meta.contains_key(&key) {
            *hits += 1;
        } else {
            *misses += 1;
        }
        self.row_meta.entry(key).or_insert_with(|| {
            let text = make_text();
            let run = TextRun {
                len: text.len(),
                font: font.clone(),
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            window
                .text_system()
                .shape_line(text, font_size, &[run], None)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_shape_meta(
        &mut self,
        text: &SharedString,
        col_kind: u8,
        active_sel: bool,
        max_w: Option<f32>,
        font_size: Pixels,
        font: &Font,
        color: Hsla,
        window: &mut Window,
        hits: &mut u32,
        misses: &mut u32,
    ) -> &ShapedLine {
        let key = (text.clone(), col_kind, active_sel);
        if self.meta.len() >= MAX_SHAPED_CACHE_ENTRIES && !self.meta.contains_key(&key) {
            self.meta.clear();
        }
        if self.meta.contains_key(&key) {
            *hits += 1;
        } else {
            *misses += 1;
        }
        let ellipsis_w = self.ellipsis_w_kind;
        self.meta.entry(key).or_insert_with(|| match max_w {
            Some(limit) => {
                shape_truncated_line(text, limit, ellipsis_w, font_size, font, color, window)
            }
            None => {
                let run = TextRun {
                    len: text.len(),
                    font: font.clone(),
                    color,
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                window
                    .text_system()
                    .shape_line(text.clone(), font_size, &[run], None)
            }
        })
    }
}

/// Shape `text` once and truncate with `…` via binary search over glyph positions when wider
/// than `max_w`, avoiding GPUI's per-frame `line_wrapper` pool locks and double-shaping.
fn shape_truncated_line(
    text: &SharedString,
    max_w: f32,
    ellipsis_w: f32,
    font_size: Pixels,
    font: &Font,
    color: Hsla,
    window: &mut Window,
) -> ShapedLine {
    let run = TextRun {
        len: text.len(),
        font: font.clone(),
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let shaped = window
        .text_system()
        .shape_line(text.clone(), font_size, &[run], None);
    if f32::from(shaped.width) <= max_w || text.is_empty() {
        return shaped;
    }

    let budget = (max_w - ellipsis_w).max(0.0);
    let raw_cut = shaped.closest_index_for_x(px(budget));
    let mut prefix = truncate_utf8_prefix_for_ellipsis(text.as_ref(), raw_cut);

    // Build and shape truncated line once; if the last glyph slightly crosses `max_w`, trim one char.
    let make_line = |s: &str, window: &mut Window| -> ShapedLine {
        let mut out = String::with_capacity(s.len() + 3);
        out.push_str(s);
        out.push('…');
        let shared = SharedString::from(out);
        let run = TextRun {
            len: shared.len(),
            font: font.clone(),
            color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        window.text_system().shape_line(shared, font_size, &[run], None)
    };

    let mut truncated = make_line(prefix, window);
    if f32::from(truncated.width) > max_w
        && let Some((last_idx, _)) = prefix.char_indices().next_back()
    {
        prefix = &prefix[..last_idx];
        truncated = make_line(prefix, window);
    }
    truncated
}

pub(super) fn truncate_utf8_prefix_for_ellipsis(text: &str, raw_byte_idx: usize) -> &str {
    let mut cut = raw_byte_idx.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    // Always drop at least one character when we know the full string overflowed.
    if cut >= text.len()
        && let Some((last_idx, _)) = text.char_indices().next_back()
    {
        cut = last_idx;
    }
    text[..cut].trim_end()
}

pub(super) fn max_scroll_for(count: usize, viewport_h: f32) -> f32 {
    if count == 0 || viewport_h <= 0.0 {
        return 0.0;
    }
    let total_h = LIST_PAD_Y * 2.0 + count as f32 * ROW_HEIGHT;
    (total_h - viewport_h).max(0.0)
}

pub(super) fn visible_row_range(count: usize, scroll_y: f32, viewport_h: f32) -> Range<usize> {
    if count == 0 || viewport_h <= 0.0 {
        return 0..0;
    }
    let first = ((scroll_y - LIST_PAD_Y) / ROW_HEIGHT).floor().max(0.0) as usize;
    let last = (((scroll_y + viewport_h - LIST_PAD_Y) / ROW_HEIGHT).ceil().max(0.0) as usize)
        .min(count);
    if first >= last {
        0..0
    } else {
        first..last
    }
}

pub(super) fn row_index_at_y(
    local_y: f32,
    scroll_y: f32,
    count: usize,
) -> Option<usize> {
    let content_y = local_y + scroll_y - LIST_PAD_Y;
    if content_y < 0.0 {
        return None;
    }
    let idx = (content_y / ROW_HEIGHT).floor() as usize;
    (idx < count).then_some(idx)
}

/// Return the range of row indices `[start..end)` intersecting `[min_content_y, max_content_y]`
/// (in list content coordinates starting at `0.0`), used by rubber-band marquee selection.
pub(super) fn marquee_row_range(
    min_content_y: f32,
    max_content_y: f32,
    count: usize,
) -> Option<Range<usize>> {
    if count == 0 || max_content_y <= LIST_PAD_Y {
        return None;
    }
    let top = (min_content_y - LIST_PAD_Y).max(0.0);
    let bottom = (max_content_y - LIST_PAD_Y).max(0.0);
    let first = (top / ROW_HEIGHT).floor() as usize;
    let last_excl = (bottom / ROW_HEIGHT).ceil() as usize;
    let start = first.min(count);
    let end = last_excl.min(count);
    (start < end).then_some(start..end)
}

pub(super) fn compute_scroll_to_item_nearest(
    idx: usize,
    count: usize,
    current_scroll_y: f32,
    viewport_h: f32,
) -> f32 {
    if count == 0 || viewport_h <= 0.0 {
        return 0.0;
    }
    let clamped_idx = idx.min(count - 1);
    let item_top = LIST_PAD_Y + clamped_idx as f32 * ROW_HEIGHT;
    let item_bottom = item_top + ROW_HEIGHT;
    let mut next = current_scroll_y;
    if item_top < current_scroll_y + LIST_PAD_Y {
        next = (item_top - LIST_PAD_Y).max(0.0);
    } else if item_bottom > current_scroll_y + viewport_h - LIST_PAD_Y {
        next = (item_bottom - viewport_h + LIST_PAD_Y).max(0.0);
    }
    next.clamp(0.0, max_scroll_for(count, viewport_h))
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
type PendingNativeDragSlot = Rc<RefCell<Option<(Point<Pixels>, SftpDragPayload)>>>;

/// Isolated GPUI view for a single SFTP pane's virtualized file list.
pub(super) struct SftpFileListView {
    side: PaneSide,
    parent: WeakEntity<SftpBrowserView>,
    state: Rc<RefCell<FileListScrollState>>,
    shape_cache: Rc<RefCell<FileListShapeCache>>,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pending_native_drag: PendingNativeDragSlot,
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    drag_candidate: Rc<RefCell<Option<SftpDragPayload>>>,
}

impl SftpFileListView {
    pub(super) fn new(
        side: PaneSide,
        parent: &Entity<SftpBrowserView>,
        cx: &mut Context<Self>,
    ) -> Self {
        // Re-render automatically whenever parent SftpBrowserView updates selection, entries,
        // focus, theme, or column prefs, while keeping scrolling isolated to this entity.
        cx.observe(parent, |_, _, cx| cx.notify()).detach();
        Self {
            side,
            parent: parent.downgrade(),
            state: Rc::new(RefCell::new(FileListScrollState::default())),
            shape_cache: Rc::new(RefCell::new(FileListShapeCache::default())),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            pending_native_drag: Rc::new(RefCell::new(None)),
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            drag_candidate: Rc::new(RefCell::new(None)),
        }
    }

    /// Hit-test a window-space pointer position against this list's rows (used during drag-over
    /// to detect hovering over a folder row).
    pub(super) fn row_index_at_window_pos(&self, position: Point<Pixels>) -> Option<usize> {
        let st = self.state.borrow();
        let local_x = f32::from(position.x - st.origin.x);
        let local_y = f32::from(position.y - st.origin.y);
        if local_x < 0.0 || local_x > st.viewport_w || local_y < 0.0 || local_y > st.viewport_h {
            return None;
        }
        row_index_at_y(local_y, st.scroll_y, st.last_count)
    }

    /// Snapshot window-space hitboxes for all currently visible folder rows in this list so
    /// native OS drag overlays can highlight specific folders live during modal drag loops.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(super) fn visible_folder_hitboxes_remote(
        &self,
        rows: &[CachedRemoteRow],
    ) -> Vec<TargetFolderHitbox> {
        let st = self.state.borrow();
        if st.viewport_h <= 0.0 || st.viewport_w <= 0.0 || rows.is_empty() {
            return Vec::new();
        }
        let x0 = f32::from(st.origin.x);
        let y0 = f32::from(st.origin.y);
        let pill_w = (st.viewport_w - ROW_OUTER_PAD_X * 2.0).max(0.0);
        let vis = visible_row_range(rows.len(), st.scroll_y, st.viewport_h);
        let mut out = Vec::new();
        for idx in vis {
            let entry = &rows[idx].entry;
            if !entry.is_dir {
                continue;
            }
            let row_y = y0 + LIST_PAD_Y + idx as f32 * ROW_HEIGHT - st.scroll_y;
            let pill_y = row_y + (ROW_HEIGHT - ROW_PILL_HEIGHT) * 0.5;
            if pill_y + ROW_PILL_HEIGHT < y0 || pill_y > y0 + st.viewport_h {
                continue;
            }
            let top = pill_y.max(y0);
            let bottom = (pill_y + ROW_PILL_HEIGHT).min(y0 + st.viewport_h);
            if bottom <= top {
                continue;
            }
            out.push(TargetFolderHitbox {
                bounds: Bounds::new(
                    point(px(x0 + ROW_OUTER_PAD_X), px(top)),
                    size(px(pill_w), px(bottom - top)),
                ),
                raw_name: entry.name.clone(),
                display_name: entry.display_name(),
            });
        }
        out
    }

    /// Snapshot window-space hitboxes for all currently visible Local folder rows.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(super) fn visible_folder_hitboxes_local(
        &self,
        rows: &[CachedLocalRow],
    ) -> Vec<TargetFolderHitbox> {
        let st = self.state.borrow();
        if st.viewport_h <= 0.0 || st.viewport_w <= 0.0 || rows.is_empty() {
            return Vec::new();
        }
        let x0 = f32::from(st.origin.x);
        let y0 = f32::from(st.origin.y);
        let pill_w = (st.viewport_w - ROW_OUTER_PAD_X * 2.0).max(0.0);
        let vis = visible_row_range(rows.len(), st.scroll_y, st.viewport_h);
        let mut out = Vec::new();
        for idx in vis {
            let entry = &rows[idx].entry;
            if !entry.is_dir || entry.is_symlink {
                continue;
            }
            let row_y = y0 + LIST_PAD_Y + idx as f32 * ROW_HEIGHT - st.scroll_y;
            let pill_y = row_y + (ROW_HEIGHT - ROW_PILL_HEIGHT) * 0.5;
            if pill_y + ROW_PILL_HEIGHT < y0 || pill_y > y0 + st.viewport_h {
                continue;
            }
            let top = pill_y.max(y0);
            let bottom = (pill_y + ROW_PILL_HEIGHT).min(y0 + st.viewport_h);
            if bottom <= top {
                continue;
            }
            out.push(TargetFolderHitbox {
                bounds: Bounds::new(
                    point(px(x0 + ROW_OUTER_PAD_X), px(top)),
                    size(px(pill_w), px(bottom - top)),
                ),
                raw_name: entry.name.clone(),
                display_name: entry.display_name(),
            });
        }
        out
    }

    pub(super) fn scroll_to_top(&mut self, cx: &mut Context<Self>) {
        let mut st = self.state.borrow_mut();
        st.scroll_y = 0.0;
        st.pending_scroll_to = None;
        drop(st);
        cx.notify();
    }

    pub(super) fn scroll_to_item_nearest(
        &mut self,
        idx: usize,
        count: usize,
        cx: &mut Context<Self>,
    ) {
        let mut st = self.state.borrow_mut();
        st.last_count = count;
        if st.viewport_h > 0.0 {
            st.scroll_y = compute_scroll_to_item_nearest(idx, count, st.scroll_y, st.viewport_h);
            st.pending_scroll_to = None;
        } else {
            st.pending_scroll_to = Some(idx);
        }
        drop(st);
        cx.notify();
    }

    fn on_scroll(&mut self, ev: &ScrollEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let delta = ev.delta.pixel_delta(px(ROW_HEIGHT));
        let dx = f32::from(delta.x);
        let dy = f32::from(delta.y);
        // Ignore horizontal-dominant swipes on touch mice / trackpads so vertical scrolling stays locked.
        if ev.delta.precise() && dx.abs() > dy.abs() * 1.5 {
            return;
        }
        if dy.abs() < f32::EPSILON {
            return;
        }
        let mut st = self.state.borrow_mut();
        if crate::perf::is_enabled() {
            let now = Instant::now();
            if let Some(prev) = st.last_scroll_at {
                let gap_us = now.saturating_duration_since(prev).as_micros() as u64;
                if gap_us < 500_000 {
                    crate::perf::record_us("sftp.list.scroll_gap", gap_us, 32_000, None);
                }
            }
            st.last_scroll_at = Some(now);
            if st.pending_scroll_since.is_none() {
                st.pending_scroll_since = Some(now);
            }
            st.scroll_events_since_paint = st.scroll_events_since_paint.saturating_add(1);
        }
        let max_s = max_scroll_for(st.last_count, st.viewport_h);
        let next_y = (st.scroll_y - dy).clamp(0.0, max_s);
        if (next_y - st.scroll_y).abs() > 0.001 {
            st.scroll_y = next_y;
            st.pending_scroll_to = None;
            drop(st);
            cx.notify();
        }
    }
}

/// Hit-test a pointer position against the list's scroll state without retaining the `RefCell`
/// borrow across any parent update.
fn hit_test_row_at_position(
    state: &RefCell<FileListScrollState>,
    position: Point<Pixels>,
) -> Option<usize> {
    let (local_y, scroll_y, count) = {
        let st = state.borrow();
        (f32::from(position.y - st.origin.y), st.scroll_y, st.last_count)
    };
    row_index_at_y(local_y, scroll_y, count)
}

/// Dispatch a file-list mouse-down event to the parent `SftpBrowserView` without holding an entity
/// lease on `SftpFileListView`.
///
/// Using `cx.listener(Self::...)` here would keep `SftpFileListView` borrowed while
/// `parent.update(...)` runs, causing a GPUI re-entrant entity update panic whenever the parent
/// synchronously updates the list view (e.g. double-clicking a local directory calls
/// `navigate_local` -> `local_list_view.update(..., scroll_to_top)`).
fn dispatch_row_mouse_down(
    state: &Rc<RefCell<FileListScrollState>>,
    side: PaneSide,
    parent: &WeakEntity<SftpBrowserView>,
    position: Point<Pixels>,
    cx: &mut App,
    dispatch: impl FnOnce(&mut SftpBrowserView, PaneSide, usize, &mut Context<SftpBrowserView>),
) -> bool {
    let Some(idx) = hit_test_row_at_position(state, position) else {
        return false;
    };
    let Some(parent) = parent.upgrade() else {
        return false;
    };
    parent.update(cx, |sftp, cx| {
        dispatch(sftp, side, idx, cx);
    });
    cx.stop_propagation();
    true
}

impl Render for SftpFileListView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(parent_entity) = self.parent.upgrade() else {
            return div().size_full().into_any_element();
        };
        let side = self.side;
        let is_remote = side == PaneSide::Remote;

        // Read count once so GPUI's `.cached()` records `parent_entity` as an accessed entity.
        let count = {
            let sftp = parent_entity.read(cx);
            if is_remote {
                sftp.cached_remote_view.len()
            } else {
                sftp.cached_local_view.len()
            }
        };
        self.state.borrow_mut().last_count = count;

        let state_left = Rc::clone(&self.state);
        let state_move = Rc::clone(&self.state);
        let state_up = Rc::clone(&self.state);
        let state_up_out = Rc::clone(&self.state);
        let self_weak_down = cx.entity().downgrade();
        let self_weak_move = cx.entity().downgrade();
        let self_weak_up = cx.entity().downgrade();
        let self_weak_up_out = cx.entity().downgrade();
        let parent_left = self.parent.clone();
        let parent_up = self.parent.clone();
        let state_right = Rc::clone(&self.state);
        let parent_right = self.parent.clone();
        let state_prepaint = Rc::clone(&self.state);
        let state_paint = Rc::clone(&self.state);
        let cache_paint = Rc::clone(&self.shape_cache);
        let parent_for_paint = parent_entity.clone();

        let list_id = if is_remote {
            "sftp-remote-list"
        } else {
            "sftp-local-list"
        };

        #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(unused_mut))]
        let mut outer = div()
            .id(list_id)
            .size_full()
            .overflow_hidden()
            .cursor_default()
            .on_scroll(cx.listener(Self::on_scroll));

        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let parent_drag_start = self.parent.clone();
            let parent_ext_drag = self.parent.clone();
            let drag_handle = SftpDragHandle::new(side, Rc::clone(&self.drag_candidate));
            outer = outer
                .on_drag(drag_handle, move |handle, cursor_offset, _window, cx| {
                    let frozen = handle.freeze_from_candidate();
                    if let Some(parent) = parent_drag_start.upgrade() {
                        parent.update(cx, |sftp, cx| {
                            sftp.pending_plain_click = None;
                            cx.notify();
                        });
                    }
                    cx.new(|_| match frozen {
                        Some(payload) => SftpDragPreview::from_payload(&payload, cursor_offset),
                        None => SftpDragPreview::empty(),
                    })
                })
                .external_drag_payload::<SftpDragHandle>(move |handle, _window, cx| {
                    let payload = handle.payload()?;
                    if let Some(parent) = parent_ext_drag.upgrade() {
                        parent.update(cx, |sftp, cx| {
                            sftp.clear_drop_target_for(None, cx);
                        });
                    }
                    payload.to_local_external_payload()
                });
        }

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let (pending_left, pending_move, pending_up, parent_native_drag) = (
            Rc::clone(&self.pending_native_drag),
            Rc::clone(&self.pending_native_drag),
            Rc::clone(&self.pending_native_drag),
            self.parent.clone(),
        );
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let (candidate_left, candidate_up) = (
            Rc::clone(&self.drag_candidate),
            Rc::clone(&self.drag_candidate),
        );

        let inner = div()
            .size_full()
            .on_mouse_down(MouseButton::Left, move |ev, window, cx| {
                // Intercept clicks on the vertical scrollbar hit zone before row selection or drag.
                let scrollbar_hit = {
                    let mut st = state_left.borrow_mut();
                    let local_x = f32::from(ev.position.x - st.origin.x);
                    let local_y = f32::from(ev.position.y - st.origin.y);
                    if st.viewport_w > SCROLLBAR_HIT_W
                        && local_x >= st.viewport_w - SCROLLBAR_HIT_W
                        && local_x <= st.viewport_w
                        && local_y >= 0.0
                        && local_y <= st.viewport_h
                        && let Some(metrics) =
                            compute_list_scrollbar(st.last_count, st.scroll_y, st.viewport_h)
                    {
                        let grab_offset = if local_y >= metrics.thumb_top
                            && local_y <= metrics.thumb_top + metrics.thumb_h
                        {
                            local_y - metrics.thumb_top
                        } else {
                            let half = metrics.thumb_h * 0.5;
                            st.scroll_y = list_scroll_for_thumb_top(metrics, local_y - half);
                            st.pending_scroll_to = None;
                            half
                        };
                        st.scrollbar_dragging = Some(grab_offset);
                        st.scrollbar_hovered = true;
                        true
                    } else {
                        false
                    }
                };
                if scrollbar_hit {
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    {
                        *pending_left.borrow_mut() = None;
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                    {
                        *candidate_left.borrow_mut() = None;
                    }
                    if let Some(view) = self_weak_down.upgrade() {
                        view.update(cx, |_, cx| cx.notify());
                    }
                    cx.stop_propagation();
                    return;
                }

                let Some(idx) = hit_test_row_at_position(&state_left, ev.position) else {
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    {
                        *pending_left.borrow_mut() = None;
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                    {
                        *candidate_left.borrow_mut() = None;
                    }
                    let additive = if cfg!(target_os = "macos") {
                        ev.modifiers.platform
                    } else {
                        ev.modifiers.control
                    };
                    let base_selection = if let Some(parent) = parent_left.upgrade() {
                        parent.update(cx, |sftp, cx| {
                            sftp.focus_handle.focus(window, cx);
                            sftp.focused_pane = side;
                            sftp.log_focused = false;
                            sftp.active_field = ActiveTextField::None;
                            sftp.context_menu = None;
                            sftp.pending_plain_click = None;
                            let base = if additive {
                                sftp.snapshot_selection(side)
                            } else {
                                if !ev.modifiers.shift {
                                    sftp.clear_selection_for(side, cx);
                                }
                                HashSet::new()
                            };
                            cx.notify();
                            base
                        })
                    } else {
                        HashSet::new()
                    };
                    {
                        let mut st = state_left.borrow_mut();
                        let local_x = f32::from(ev.position.x - st.origin.x);
                        let local_y = f32::from(ev.position.y - st.origin.y);
                        st.marquee = Some(MarqueeDragState {
                            anchor_x: local_x,
                            anchor_content_y: local_y + st.scroll_y,
                            current_x: local_x,
                            current_y: local_y,
                            active: false,
                            additive,
                            base_selection,
                        });
                    }
                    if let Some(view) = self_weak_down.upgrade() {
                        view.update(cx, |_, cx| cx.notify());
                    }
                    cx.stop_propagation();
                    return;
                };
                let Some(parent) = parent_left.upgrade() else {
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    {
                        *pending_left.borrow_mut() = None;
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                    {
                        *candidate_left.borrow_mut() = None;
                    }
                    return;
                };
                let additive = if cfg!(target_os = "macos") {
                    ev.modifiers.platform
                } else {
                    ev.modifiers.control
                };
                let in_blank_row_gap = {
                    let st = state_left.borrow();
                    let local_x = f32::from(ev.position.x - st.origin.x);
                    let in_outer_margin = local_x < ROW_OUTER_PAD_X
                        || local_x > (st.viewport_w - ROW_OUTER_PAD_X).max(0.0);
                    let in_name_meta_gap = st.row_name_right.get(&idx).is_some_and(|&name_r| {
                        local_x > name_r + 14.0 && local_x < st.meta_left_local_x - 8.0
                    });
                    in_outer_margin || in_name_meta_gap
                };
                let (was_selected, base_before_click) = parent.read_with(cx, |sftp, _| {
                    (
                        sftp.is_row_selected(side, idx),
                        if additive {
                            sftp.snapshot_selection(side)
                        } else {
                            HashSet::new()
                        },
                    )
                });
                let arm_marquee_on_drag =
                    ev.click_count == 1 && !ev.modifiers.shift && !was_selected && in_blank_row_gap;

                let payload = parent.update(cx, |sftp, cx| {
                    sftp.handle_file_row_left_click(side, idx, ev, window, cx);
                    if ev.click_count == 1 && !arm_marquee_on_drag {
                        sftp.build_drag_payload(side)
                    } else {
                        None
                    }
                });
                if arm_marquee_on_drag {
                    let mut st = state_left.borrow_mut();
                    let local_x = f32::from(ev.position.x - st.origin.x);
                    let local_y = f32::from(ev.position.y - st.origin.y);
                    st.marquee = Some(MarqueeDragState {
                        anchor_x: local_x,
                        anchor_content_y: local_y + st.scroll_y,
                        current_x: local_x,
                        current_y: local_y,
                        active: false,
                        additive,
                        base_selection: base_before_click,
                    });
                    if let Some(view) = self_weak_down.upgrade() {
                        view.update(cx, |_, cx| cx.notify());
                    }
                } else {
                    state_left.borrow_mut().marquee = None;
                }
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                {
                    *pending_left.borrow_mut() = payload.map(|p| (ev.position, p));
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    *candidate_left.borrow_mut() = payload;
                }
                if ev.click_count >= 2 || arm_marquee_on_drag {
                    cx.stop_propagation();
                }
            })
            .on_mouse_up(MouseButton::Left, move |_, _, cx| {
                let was_dragging_ui = {
                    let mut st = state_up.borrow_mut();
                    let sb = st.scrollbar_dragging.take().is_some();
                    let mq = st.marquee.take().is_some();
                    sb || mq
                };
                if was_dragging_ui {
                    if let Some(view) = self_weak_up.upgrade() {
                        view.update(cx, |_, cx| cx.notify());
                    }
                    return;
                }
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                {
                    *pending_up.borrow_mut() = None;
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    *candidate_up.borrow_mut() = None;
                }
                if let Some(parent) = parent_up.upgrade() {
                    parent.update(cx, |sftp, cx| {
                        sftp.handle_file_row_left_mouse_up(side, cx);
                    });
                }
            })
            .on_mouse_up_out(MouseButton::Left, move |_, _, cx| {
                let changed = {
                    let mut st = state_up_out.borrow_mut();
                    let d = st.scrollbar_dragging.take().is_some();
                    let m = st.marquee.take().is_some();
                    let h = st.scrollbar_hovered;
                    st.scrollbar_hovered = false;
                    d || m || h
                };
                if changed && let Some(view) = self_weak_up_out.upgrade() {
                    view.update(cx, |_, cx| cx.notify());
                }
            })
            .on_mouse_down(MouseButton::Right, move |ev, window, cx| {
                dispatch_row_mouse_down(
                    &state_right,
                    side,
                    &parent_right,
                    ev.position,
                    cx,
                    |sftp, side, idx, cx| {
                        sftp.handle_file_row_right_click(side, idx, ev, window, cx);
                    },
                );
            })
            .on_mouse_move(move |ev, window, cx| {
                let (sb_changed, sb_dragging) = {
                    let mut st = state_move.borrow_mut();
                    let local_x = f32::from(ev.position.x - st.origin.x);
                    let local_y = f32::from(ev.position.y - st.origin.y);
                    if let Some(grab_offset) = st.scrollbar_dragging {
                        if ev.pressed_button != Some(MouseButton::Left) {
                            st.scrollbar_dragging = None;
                            st.scrollbar_hovered = false;
                            (true, false)
                        } else if let Some(metrics) =
                            compute_list_scrollbar(st.last_count, st.scroll_y, st.viewport_h)
                        {
                            let next = list_scroll_for_thumb_top(metrics, local_y - grab_offset);
                            let moved = (next - st.scroll_y).abs() > 0.01;
                            st.scroll_y = next;
                            st.pending_scroll_to = None;
                            (moved, true)
                        } else {
                            (false, true)
                        }
                    } else {
                        let over = st.viewport_w > SCROLLBAR_HIT_W
                            && local_x >= st.viewport_w - SCROLLBAR_HIT_W
                            && local_x <= st.viewport_w
                            && local_y >= 0.0
                            && local_y <= st.viewport_h
                            && compute_list_scrollbar(st.last_count, st.scroll_y, st.viewport_h)
                                .is_some();
                        let changed = over != st.scrollbar_hovered;
                        st.scrollbar_hovered = over;
                        (changed, false)
                    }
                };
                if sb_changed && let Some(view) = self_weak_move.upgrade() {
                    view.update(cx, |_, cx| cx.notify());
                }
                if sb_dragging {
                    return;
                }

                #[cfg(any(target_os = "macos", target_os = "windows"))]
                {
                    if ev.pressed_button != Some(MouseButton::Left) {
                        if pending_move.borrow().is_some() {
                            *pending_move.borrow_mut() = None;
                        }
                        return;
                    }
                    let ready = pending_move
                        .borrow()
                        .as_ref()
                        .is_some_and(|(start, _)| exceeded_drag_threshold(*start, ev.position));
                    if !ready {
                        return;
                    }
                    let Some((_, payload)) = pending_move.borrow_mut().take() else {
                        return;
                    };
                    if let Some(parent) = parent_native_drag.upgrade() {
                        parent.update(cx, |sftp, cx| {
                            sftp.begin_native_drag(payload, window, cx);
                        });
                    }
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    let _ = window;
                }
            });

        let marquee_tracking = self.state.borrow().marquee.is_some();
        let state_marquee_win = Rc::clone(&self.state);
        let parent_marquee_win = self.parent.clone();
        let self_weak_marquee = cx.entity().downgrade();

        outer
            .relative()
            .child(
                inner
                    .child(
                        canvas(
                    move |bounds, _window, _cx| {
                        let mut st = state_prepaint.borrow_mut();
                        let vh = f32::from(bounds.size.height).max(0.0);
                        let vw = f32::from(bounds.size.width).max(0.0);
                        st.origin = bounds.origin;
                        st.viewport_h = vh;
                        st.viewport_w = vw;
                        st.last_count = count;
                        if let Some(target_idx) = st.pending_scroll_to.take() {
                            st.scroll_y =
                                compute_scroll_to_item_nearest(target_idx, count, st.scroll_y, vh);
                        } else {
                            st.scroll_y = st.scroll_y.clamp(0.0, max_scroll_for(count, vh));
                        }
                        bounds
                    },
                    move |bounds, _, window, cx| {
                        let perf_t0 = if crate::perf::is_enabled() {
                            Some(Instant::now())
                        } else {
                            None
                        };
                        let vh = f32::from(bounds.size.height).max(0.0);
                        let vw = f32::from(bounds.size.width).max(0.0);
                        if vh <= 0.0 || vw <= 0.0 {
                            return;
                        }

                        // Snapshot cheap `Arc` rows, scalar theme/prefs, and per-visible-row
                        // selection flags so `cx` is released before `ShapedLine::paint(&mut App)`.
                        enum RowsArc {
                            Remote(Arc<Vec<CachedRemoteRow>>),
                            Local(Arc<Vec<CachedLocalRow>>),
                        }
                        let (
                            rows_arc,
                            row_count,
                            view_gen,
                            scroll_y,
                            vis_range,
                            vis_selected,
                            drop_folder_idx,
                            is_dark,
                            pane_focused,
                            accent,
                            accent_fg,
                            accent_meta_fg,
                            file_fg,
                            meta_fg,
                            unfocused_sel_bg,
                            scrollbar_color,
                            show_size,
                            show_date,
                            show_kind,
                            show_perms,
                            date_is_iso,
                            date_w,
                            ui_font_family,
                            mono_font_family,
                        ) = {
                            let sftp = parent_for_paint.read(cx);
                            let (rows_arc, row_count, view_gen) = if is_remote {
                                let arc = Arc::clone(&sftp.cached_remote_view);
                                let len = arc.len();
                                (RowsArc::Remote(arc), len, sftp.remote_view_gen)
                            } else {
                                let arc = Arc::clone(&sftp.cached_local_view);
                                let len = arc.len();
                                (RowsArc::Local(arc), len, sftp.local_view_gen)
                            };
                            if row_count == 0 {
                                return;
                            }
                            let scroll_y = state_paint
                                .borrow()
                                .scroll_y
                                .clamp(0.0, max_scroll_for(row_count, vh));
                            let vis_range = visible_row_range(row_count, scroll_y, vh);
                            if vis_range.is_empty() {
                                return;
                            }
                            let vis_selected: Vec<bool> = match &rows_arc {
                                RowsArc::Remote(rows) => vis_range
                                    .clone()
                                    .map(|i| sftp.remote_selected.contains(&rows[i].entry.name))
                                    .collect(),
                                RowsArc::Local(rows) => vis_range
                                    .clone()
                                    .map(|i| sftp.local_selected.contains(&rows[i].entry.name))
                                    .collect(),
                            };
                            let drop_folder_idx = sftp
                                .drop_target
                                .as_ref()
                                .filter(|dt| dt.side == side)
                                .and_then(|dt| dt.folder_row_idx);
                            let is_dark = sftp.theme.is_ui_dark();
                            let pane_focused = sftp.focused_pane == side;
                            let accent = sftp.theme.accent;
                            let accent_fg = sftp.theme.accent_fg;
                            let accent_meta_fg = accent_fg.opacity(0.86);
                            let file_fg: Hsla = if is_dark {
                                sftp.theme.text_primary
                            } else {
                                rgb(0x111827).into()
                            };
                            let meta_fg: Hsla = if is_dark {
                                rgb(0x7c8597).into()
                            } else {
                                rgb(0x8a919e).into()
                            };
                            let unfocused_sel_bg: Hsla = if is_dark {
                                rgba(0xffffff1a).into()
                            } else {
                                rgb(0xe5e7eb).into()
                            };
                            let scrollbar_color = sftp.theme.text_muted.opacity(0.32);
                            let date_is_iso = sftp.prefs.date_format == "iso";
                            let date_w = if date_is_iso {
                                DATE_COL_W_ISO
                            } else {
                                DATE_COL_W_READABLE
                            };
                            (
                                rows_arc,
                                row_count,
                                view_gen,
                                scroll_y,
                                vis_range,
                                vis_selected,
                                drop_folder_idx,
                                is_dark,
                                pane_focused,
                                accent,
                                accent_fg,
                                accent_meta_fg,
                                file_fg,
                                meta_fg,
                                unfocused_sel_bg,
                                scrollbar_color,
                                sftp.prefs.show_size,
                                sftp.prefs.show_date,
                                sftp.prefs.show_kind,
                                sftp.prefs.show_permissions,
                                date_is_iso,
                                date_w,
                                sftp.ui_font_family.clone(),
                                sftp.mono_font_family.clone(),
                            )
                        };

                        let x0 = f32::from(bounds.origin.x);
                        let y0 = f32::from(bounds.origin.y);
                        let inner_left = x0 + ROW_OUTER_PAD_X + ROW_INNER_PAD_X;
                        let inner_right = x0 + vw - ROW_OUTER_PAD_X - ROW_INNER_PAD_X;
                        let mut cursor_right = inner_right;

                        let perms_x = if show_perms {
                            let x = cursor_right - PERMS_COL_W;
                            cursor_right = x - COL_GAP;
                            Some(x)
                        } else {
                            None
                        };
                        let kind_x = if show_kind {
                            let x = cursor_right - KIND_COL_W;
                            cursor_right = x - COL_GAP;
                            Some(x)
                        } else {
                            None
                        };
                        let date_x = if show_date {
                            let x = cursor_right - date_w;
                            cursor_right = x - COL_GAP;
                            Some(x)
                        } else {
                            None
                        };
                        let size_x = if show_size {
                            let x = cursor_right - SIZE_COL_W;
                            cursor_right = x - COL_GAP;
                            Some(x)
                        } else {
                            None
                        };

                        let icon_x = inner_left;
                        let name_x = inner_left + ICON_W + ICON_GAP;
                        let name_max_w = (cursor_right - name_x).max(20.0);
                        let meta_left_local_x = (cursor_right - x0).max(0.0);
                        {
                            let mut st = state_paint.borrow_mut();
                            st.row_name_right.clear();
                            st.meta_left_local_x = meta_left_local_x;
                        }

                        let ui_font = Font {
                            family: ui_font_family.clone(),
                            ..Font::default()
                        };
                        let mono_font = Font {
                            family: mono_font_family.clone(),
                            ..Font::default()
                        };

                        let epoch = ShapeCacheEpoch {
                            view_gen,
                            date_is_iso,
                            name_max_w_i32: name_max_w.round() as i32,
                            kind_max_w_i32: KIND_COL_W as i32,
                            ui_font: ui_font_family,
                            mono_font: mono_font_family,
                            file_fg: hsla_bits(file_fg),
                            meta_fg: hsla_bits(meta_fg),
                            accent_fg: hsla_bits(accent_fg),
                            accent_meta_fg: hsla_bits(accent_meta_fg),
                        };

                        let date_fmt_str = if date_is_iso { "iso" } else { "readable" };

                        let mut cache = cache_paint.borrow_mut();
                        cache.sync_epoch(epoch, &ui_font, window);

                        let row_pill_w = (vw - ROW_OUTER_PAD_X * 2.0).max(0.0);
                        let row_line_h = px(ROW_HEIGHT);
                        let vis_count = vis_range.len();
                        let mut cache_hits = 0u32;
                        let mut cache_misses = 0u32;

                        window.with_content_mask(Some(ContentMask { bounds }), |window| {
                            for (vis_offset, idx) in vis_range.enumerate() {
                                let (entry_name, kind_label, icon_kind, is_dir, is_symlink, mtime) =
                                    match &rows_arc {
                                        RowsArc::Remote(rows) => {
                                            let r = &rows[idx];
                                            (
                                                r.entry.name.as_str(),
                                                r.kind_label,
                                                r.icon_kind,
                                                r.entry.is_dir,
                                                r.entry.is_symlink,
                                                r.entry.mtime,
                                            )
                                        }
                                        RowsArc::Local(rows) => {
                                            let r = &rows[idx];
                                            (
                                                r.entry.name.as_str(),
                                                r.kind_label,
                                                r.icon_kind,
                                                r.entry.is_dir,
                                                r.entry.is_symlink,
                                                r.entry.mtime,
                                            )
                                        }
                                    };

                                let selected = vis_selected[vis_offset];
                                let active_sel = selected && pane_focused;

                                let row_y = y0 + LIST_PAD_Y + idx as f32 * ROW_HEIGHT - scroll_y;

                                // Row selection background pill
                                if selected {
                                    let bg = if active_sel { accent } else { unfocused_sel_bg };
                                    window.paint_quad(gpui::quad(
                                        Bounds::new(
                                            point(
                                                px(x0 + ROW_OUTER_PAD_X),
                                                px(row_y + (ROW_HEIGHT - ROW_PILL_HEIGHT) * 0.5),
                                            ),
                                            size(px(row_pill_w), px(ROW_PILL_HEIGHT)),
                                        ),
                                        px(5.0),
                                        bg,
                                        px(0.0),
                                        gpui::transparent_black(),
                                        gpui::BorderStyle::Solid,
                                    ));
                                }
                                if drop_folder_idx == Some(idx) {
                                    window.paint_quad(gpui::quad(
                                        Bounds::new(
                                            point(
                                                px(x0 + ROW_OUTER_PAD_X),
                                                px(row_y + (ROW_HEIGHT - ROW_PILL_HEIGHT) * 0.5),
                                            ),
                                            size(px(row_pill_w), px(ROW_PILL_HEIGHT)),
                                        ),
                                        px(5.0),
                                        accent.opacity(0.16),
                                        px(1.5),
                                        accent,
                                        gpui::BorderStyle::Solid,
                                    ));
                                }

                                // Native OS file/folder icon (cached 32x32 Retina bitmap), with
                                // custom vector fallback on platforms without OS icon lookup.
                                let icon_y = row_y + (ROW_HEIGHT - ICON_H) * 0.5;
                                if let Some(os_icon) = lookup_os_file_icon(is_dir, entry_name) {
                                    let icon_bounds = Bounds::new(
                                        point(px(icon_x), px(icon_y)),
                                        size(px(ICON_W), px(ICON_H)),
                                    );
                                    let _ = window.paint_image(
                                        icon_bounds,
                                        icon_bounds,
                                        gpui::Corners::default(),
                                        os_icon,
                                        0,
                                        false,
                                    );
                                    if is_symlink {
                                        // Subtle Finder-style symlink badge at bottom-right corner
                                        window.paint_quad(gpui::quad(
                                            Bounds::new(
                                                point(px(icon_x + 9.0), px(icon_y + 9.0)),
                                                size(px(7.0), px(7.0)),
                                            ),
                                            px(1.5),
                                            if is_dark {
                                                rgb(0x1f2430)
                                            } else {
                                                rgb(0xffffff)
                                            },
                                            px(0.75),
                                            if is_dark {
                                                rgb(0x94a3b8)
                                            } else {
                                                rgb(0x64748b)
                                            },
                                            gpui::BorderStyle::Solid,
                                        ));
                                    }
                                } else {
                                    paint_entry_icon(
                                        px(icon_x),
                                        px(icon_y),
                                        icon_kind,
                                        is_dir,
                                        is_symlink,
                                        is_dark,
                                        active_sel,
                                        window,
                                    );
                                }

                                let name_color = if active_sel { accent_fg } else { file_fg };
                                let col_meta_color = if active_sel { accent_meta_fg } else { meta_fg };

                                // Name column (lazily sanitized on cache miss only)
                                let shaped_name = cache.get_or_shape_name(
                                    idx,
                                    active_sel,
                                    || match &rows_arc {
                                        RowsArc::Remote(rows) => {
                                            SharedString::from(rows[idx].entry.display_name())
                                        }
                                        RowsArc::Local(rows) => {
                                            SharedString::from(rows[idx].entry.display_name())
                                        }
                                    },
                                    name_max_w,
                                    &ui_font,
                                    name_color,
                                    window,
                                    &mut cache_hits,
                                    &mut cache_misses,
                                );
                                let name_right_local =
                                    (name_x - x0) + f32::from(shaped_name.width);
                                state_paint.borrow_mut().row_name_right.insert(idx, name_right_local);
                                let _ = shaped_name.paint(
                                    point(px(name_x), px(row_y)),
                                    row_line_h,
                                    TextAlign::Left,
                                    None,
                                    window,
                                    cx,
                                );

                                // Size column (right-aligned, lazily formatted on cache miss)
                                if let Some(sx) = size_x {
                                    let shaped_size = cache.get_or_shape_row_meta(
                                        idx,
                                        0,
                                        active_sel,
                                        || match &rows_arc {
                                            RowsArc::Remote(rows) => {
                                                SharedString::from(rows[idx].entry.formatted_size())
                                            }
                                            RowsArc::Local(rows) => {
                                                SharedString::from(rows[idx].entry.formatted_size())
                                            }
                                        },
                                        px(11.5),
                                        &ui_font,
                                        col_meta_color,
                                        window,
                                        &mut cache_hits,
                                        &mut cache_misses,
                                    );
                                    let draw_x = (sx + SIZE_COL_W - f32::from(shaped_size.width)).max(sx);
                                    let _ = shaped_size.paint(
                                        point(px(draw_x), px(row_y)),
                                        row_line_h,
                                        TextAlign::Left,
                                        None,
                                        window,
                                        cx,
                                    );
                                }

                                // Date column (lazily formatted via localtime_r on cache miss only)
                                if let Some(dx) = date_x {
                                    let shaped_date = cache.get_or_shape_row_meta(
                                        idx,
                                        1,
                                        active_sel,
                                        || SharedString::from(format_sftp_mtime(mtime, date_fmt_str)),
                                        px(11.5),
                                        &ui_font,
                                        col_meta_color,
                                        window,
                                        &mut cache_hits,
                                        &mut cache_misses,
                                    );
                                    let _ = shaped_date.paint(
                                        point(px(dx + DATE_PAD_L), px(row_y)),
                                        row_line_h,
                                        TextAlign::Left,
                                        None,
                                        window,
                                        cx,
                                    );
                                }

                                // Kind column (small static label set shared across rows)
                                if let Some(kx) = kind_x {
                                    let kind_shared = SharedString::from(kind_label);
                                    let shaped_kind = cache.get_or_shape_meta(
                                        &kind_shared,
                                        2,
                                        active_sel,
                                        Some(KIND_COL_W),
                                        px(11.5),
                                        &ui_font,
                                        col_meta_color,
                                        window,
                                        &mut cache_hits,
                                        &mut cache_misses,
                                    );
                                    let _ = shaped_kind.paint(
                                        point(px(kx), px(row_y)),
                                        row_line_h,
                                        TextAlign::Left,
                                        None,
                                        window,
                                        cx,
                                    );
                                }

                                // Permissions column (lazily formatted on cache miss only)
                                if let Some(px_col) = perms_x {
                                    let shaped_perms = cache.get_or_shape_row_meta(
                                        idx,
                                        3,
                                        active_sel,
                                        || match &rows_arc {
                                            RowsArc::Remote(rows) => SharedString::from(
                                                rows[idx].entry.formatted_permissions(),
                                            ),
                                            RowsArc::Local(rows) => SharedString::from(
                                                rows[idx].entry.formatted_permissions(),
                                            ),
                                        },
                                        px(10.5),
                                        &mono_font,
                                        col_meta_color,
                                        window,
                                        &mut cache_hits,
                                        &mut cache_misses,
                                    );
                                    let _ = shaped_perms.paint(
                                        point(px(px_col), px(row_y)),
                                        row_line_h,
                                        TextAlign::Left,
                                        None,
                                        window,
                                        cx,
                                    );
                                }
                            }

                            // Translucent rubber-band marquee selection rectangle
                            let marquee_rect = {
                                let st = state_paint.borrow();
                                st.marquee.as_ref().filter(|m| m.active).map(|m| {
                                    let ay = (m.anchor_content_y - scroll_y).clamp(0.0, vh);
                                    let cy = m.current_y.clamp(0.0, vh);
                                    let ax = m.anchor_x.clamp(0.0, vw);
                                    let cx_pos = m.current_x.clamp(0.0, vw);
                                    let rx = ax.min(cx_pos);
                                    let ry = ay.min(cy);
                                    let rw = (ax - cx_pos).abs().max(1.0);
                                    let rh = (ay - cy).abs().max(1.0);
                                    (rx, ry, rw, rh)
                                })
                            };
                            if let Some((rx, ry, rw, rh)) = marquee_rect {
                                window.paint_quad(gpui::quad(
                                    Bounds::new(
                                        point(px(x0 + rx), px(y0 + ry)),
                                        size(px(rw), px(rh)),
                                    ),
                                    px(3.0),
                                    accent.opacity(0.14),
                                    px(1.0),
                                    accent.opacity(0.75),
                                    gpui::BorderStyle::Solid,
                                ));
                            }

                            // Interactive overlay scrollbar thumb (widens & highlights on hover/drag)
                            if let Some(sb) = compute_list_scrollbar(row_count, scroll_y, vh) {
                                let (sb_hovered, sb_dragging) = {
                                    let st = state_paint.borrow();
                                    (st.scrollbar_hovered, st.scrollbar_dragging.is_some())
                                };
                                let active = sb_hovered || sb_dragging;
                                let thumb_w = if active { 6.0 } else { 4.0 };
                                let thumb_x = x0 + vw - thumb_w - 2.0;
                                let thumb_color = if sb_dragging {
                                    scrollbar_color.alpha(0.75)
                                } else if sb_hovered {
                                    scrollbar_color.alpha(0.55)
                                } else {
                                    scrollbar_color
                                };
                                window.paint_quad(gpui::quad(
                                    Bounds::new(
                                        point(px(thumb_x), px(y0 + sb.thumb_top)),
                                        size(px(thumb_w), px(sb.thumb_h)),
                                    ),
                                    px(thumb_w * 0.5),
                                    thumb_color,
                                    px(0.0),
                                    gpui::transparent_black(),
                                    gpui::BorderStyle::Solid,
                                ));
                            }
                        });

                        if let Some(t0) = perf_t0 {
                            let paint_us = t0.elapsed().as_micros() as u64;
                            let side_label = if is_remote { "remote" } else { "local" };
                            let (scroll_since, events_in_frame) = {
                                let mut st = state_paint.borrow_mut();
                                let since = st.pending_scroll_since.take();
                                let evs = st.scroll_events_since_paint;
                                st.scroll_events_since_paint = 0;
                                (since, evs)
                            };
                            crate::perf::record_us(
                                "sftp.list.paint",
                                paint_us,
                                4_000,
                                Some(format!(
                                    "side={side_label} vis={vis_count}/{row_count} hits={cache_hits} misses={cache_misses} evs={events_in_frame}"
                                )),
                            );
                            if let Some(since) = scroll_since {
                                let e2p_us = since.elapsed().as_micros() as u64;
                                crate::perf::record_us(
                                    "sftp.list.scroll_to_paint",
                                    e2p_us,
                                    16_000,
                                    Some(format!(
                                        "side={side_label} paint_us={paint_us} evs={events_in_frame} misses={cache_misses}"
                                    )),
                                );
                            }
                        }
                    },
                )
                .size_full(),
                    ),
            )
            .when(marquee_tracking, |el| {
                let st_move = Rc::clone(&state_marquee_win);
                let st_up = state_marquee_win;
                let parent_move = parent_marquee_win;
                let self_move = self_weak_marquee.clone();
                let self_up = self_weak_marquee;
                el.child(
                    canvas(
                        |_, _, _| {},
                        move |_, _, window, _cx| {
                            let st_m = Rc::clone(&st_move);
                            let p_m = parent_move.clone();
                            let v_m = self_move.clone();
                            window.on_mouse_event(
                                move |ev: &MouseMoveEvent, phase, _window, cx| {
                                    if phase != DispatchPhase::Bubble {
                                        return;
                                    }
                                    if ev.pressed_button != Some(MouseButton::Left) {
                                        let cleared = st_m.borrow_mut().marquee.take().is_some();
                                        if cleared && let Some(v) = v_m.upgrade() {
                                            v.update(cx, |_, cx| cx.notify());
                                        }
                                        return;
                                    }
                                    let update = {
                                        let mut st = st_m.borrow_mut();
                                        let origin_x = f32::from(st.origin.x);
                                        let origin_y = f32::from(st.origin.y);
                                        let vh = st.viewport_h;
                                        let row_count = st.last_count;
                                        let max_s = max_scroll_for(row_count, vh);
                                        let local_x = f32::from(ev.position.x) - origin_x;
                                        let local_y = f32::from(ev.position.y) - origin_y;

                                        let cur_scroll_y = st.scroll_y;
                                        let marquee_step = if let Some(m) = st.marquee.as_mut() {
                                            m.current_x = local_x;
                                            m.current_y = local_y;
                                            if !m.active {
                                                let anchor_vy = m.anchor_content_y - cur_scroll_y;
                                                let dx = local_x - m.anchor_x;
                                                let dy = local_y - anchor_vy;
                                                if dx * dx + dy * dy
                                                    >= MARQUEE_THRESHOLD_PX * MARQUEE_THRESHOLD_PX
                                                {
                                                    m.active = true;
                                                }
                                            }
                                            if m.active {
                                                Some((
                                                    m.anchor_content_y,
                                                    m.additive,
                                                    m.base_selection.clone(),
                                                ))
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some((anchor_cy, additive, base)) = marquee_step {
                                            // Auto-scroll smoothly when dragging above/below viewport
                                            if local_y < 0.0 && st.scroll_y > 0.0 {
                                                let step = (-local_y).clamp(4.0, 28.0);
                                                st.scroll_y = (st.scroll_y - step).max(0.0);
                                            } else if local_y > vh && st.scroll_y < max_s {
                                                let step = (local_y - vh).clamp(4.0, 28.0);
                                                st.scroll_y = (st.scroll_y + step).min(max_s);
                                            }
                                            let cur_cy = local_y.clamp(0.0, vh) + st.scroll_y;
                                            let min_cy = anchor_cy.min(cur_cy);
                                            let max_cy = anchor_cy.max(cur_cy);
                                            let range =
                                                marquee_row_range(min_cy, max_cy, row_count);
                                            Some((range, additive, base))
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some((range, additive, base)) = update {
                                        if let Some(parent) = p_m.upgrade() {
                                            parent.update(cx, |sftp, cx| {
                                                sftp.apply_marquee_selection(
                                                    side, range, additive, &base, cx,
                                                );
                                            });
                                        }
                                        if let Some(v) = v_m.upgrade() {
                                            v.update(cx, |_, cx| cx.notify());
                                        }
                                    }
                                },
                            );
                            let st_u = Rc::clone(&st_up);
                            let v_u = self_up.clone();
                            window.on_mouse_event(
                                move |_ev: &MouseUpEvent, phase, _window, cx| {
                                    if phase == DispatchPhase::Bubble
                                        && st_u.borrow_mut().marquee.take().is_some()
                                        && let Some(v) = v_u.upgrade()
                                    {
                                        v.update(cx, |_, cx| cx.notify());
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_range_and_hit_testing_account_for_padding_and_scroll() {
        assert_eq!(visible_row_range(0, 0.0, 200.0), 0..0);
        // At scroll_y = 0, top padding is 6px, viewport 100px shows rows 0..5.
        assert_eq!(visible_row_range(50, 0.0, 100.0), 0..5);
        // Clicking inside top padding returns None.
        assert_eq!(row_index_at_y(2.0, 0.0, 50), None);
        // Clicking at y = 6.0 hits row 0; y = 28.0 hits row 1.
        assert_eq!(row_index_at_y(6.0, 0.0, 50), Some(0));
        assert_eq!(row_index_at_y(28.0, 0.0, 50), Some(1));
        // Scrolled down by 220px (10 rows), y = 6.0 hits row 10.
        assert_eq!(row_index_at_y(6.0, 220.0, 50), Some(10));
        // Clicking past the last row returns None.
        assert_eq!(row_index_at_y(80.0, 0.0, 2), None);
    }

    #[test]
    fn scroll_to_item_nearest_scrolls_minimally_and_clamps() {
        let count = 100;
        let vh = 220.0; // ~9-10 rows visible
        let max_s = max_scroll_for(count, vh);
        assert!(max_s > 0.0);

        // Item 2 is already visible at scroll_y = 0 -> stays 0.
        assert_eq!(compute_scroll_to_item_nearest(2, count, 0.0, vh), 0.0);

        // Item 20 is below viewport -> scrolls just enough to reveal bottom of row 20.
        let s = compute_scroll_to_item_nearest(20, count, 0.0, vh);
        assert!(s > 0.0 && s <= max_s);
        let vis = visible_row_range(count, s, vh);
        assert!(vis.contains(&20));

        // Scrolling back up to item 3 reveals row 3 at the top.
        let s_up = compute_scroll_to_item_nearest(3, count, s, vh);
        assert_eq!(s_up, 3.0 * ROW_HEIGHT);
    }

    #[test]
    fn utf8_truncation_prefix_never_splits_multibyte_chars() {
        let name = "Sökningar - åäö.xlsx";
        // Byte 2 is in the middle of 'ö' (bytes 1..3).
        assert_eq!(truncate_utf8_prefix_for_ellipsis(name, 2), "S");
        // Full length still trims at least one char so ellipsis shortens it.
        assert_eq!(
            truncate_utf8_prefix_for_ellipsis("abc", 3),
            "ab"
        );
        assert_eq!(truncate_utf8_prefix_for_ellipsis("a", 1), "");
    }

    #[test]
    fn hit_test_row_at_position_accounts_for_origin_and_releases_state_borrow() {
        let state = RefCell::new(FileListScrollState {
            scroll_y: 5.0 * ROW_HEIGHT,
            viewport_h: 100.0,
            origin: point(px(10.0), px(20.0)),
            last_count: 10,
            ..FileListScrollState::default()
        });

        assert_eq!(
            hit_test_row_at_position(&state, point(px(30.0), px(20.0 + LIST_PAD_Y + 4.0))),
            Some(5)
        );
        // Clicking past the last row returns None so pane-level handlers still receive the event.
        assert_eq!(
            hit_test_row_at_position(
                &state,
                point(px(30.0), px(20.0 + LIST_PAD_Y + 5.0 * ROW_HEIGHT + 1.0))
            ),
            None
        );
        // State borrow must already be dropped so a synchronous scroll reset cannot panic.
        state.borrow_mut().scroll_y = 0.0;
        assert_eq!(state.borrow().scroll_y, 0.0);
    }

    #[test]
    fn list_scrollbar_metrics_and_drag_mapping_roundtrip() {
        assert!(compute_list_scrollbar(2, 0.0, 200.0).is_none());
        let top = compute_list_scrollbar(100, 0.0, 220.0).expect("scrollable");
        assert!((top.thumb_top - top.track_top).abs() < 0.01);
        assert!(top.thumb_h >= SCROLLBAR_MIN_THUMB_H);

        let bottom_scroll = list_scroll_for_thumb_top(top, top.track_top + top.track_h);
        assert!((bottom_scroll - top.max_scroll).abs() < 0.01);

        let mid_top = top.track_top + (top.track_h - top.thumb_h) * 0.5;
        let mid_scroll = list_scroll_for_thumb_top(top, mid_top);
        assert!((mid_scroll - top.max_scroll * 0.5).abs() < 0.5);
    }

    #[test]
    fn marquee_row_range_selects_intersecting_rows_in_both_directions() {
        assert_eq!(marquee_row_range(0.0, 4.0, 10), None);
        assert_eq!(marquee_row_range(0.0, 100.0, 0), None);
        // Dragging from below row 3 up to row 1 selects rows 1..4
        let top_y = LIST_PAD_Y + ROW_HEIGHT + 5.0; // inside row 1
        let bot_y = LIST_PAD_Y + 3.0 * ROW_HEIGHT + 10.0; // inside row 3
        assert_eq!(marquee_row_range(top_y, bot_y, 10), Some(1..4));
        // Dragging starting from empty space below last row (count = 4) up into row 2 selects 2..4
        let empty_y = LIST_PAD_Y + 8.0 * ROW_HEIGHT;
        assert_eq!(
            marquee_row_range(LIST_PAD_Y + 2.0 * ROW_HEIGHT + 2.0, empty_y, 4),
            Some(2..4)
        );
        // Dragging entirely in empty space below last row selects nothing
        assert_eq!(
            marquee_row_range(LIST_PAD_Y + 5.0 * ROW_HEIGHT, empty_y, 4),
            None
        );
    }
}
