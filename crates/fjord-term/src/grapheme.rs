//! DEC Mode 2027 (Unicode Core / UAX #29 Extended Grapheme Cluster) handler wrapping
//! `alacritty_terminal::Term`.
//!
//! When Mode 2027 (`CSI ? 2027 h`) is enabled, printable codepoints are segmented into
//! UAX #29 extended grapheme clusters and sized with Unicode 16/17 display width rules:
//! - ZWJ sequences (`👨‍👩‍👧‍👦`, `👩‍💻`, `🏳️‍🌈`) stay in one 2-column cell
//! - Regional Indicator flag pairs (`🇸🇪`) and skin-tone modifiers (`👍🏽`) occupy 2 columns
//! - Variation Selector 16 (`U+FE0F`) promotes emoji presentation (`⚠️`, `❤️`) to 2 columns
//! - Variation Selector 15 (`U+FE0E`) narrows text presentation (`⚡︎`) to 1 column
//! - Keycap (`1️⃣`) and tag sequences (`🏴󠁧󠁢󠁥󠁮󠁧󠁿`) stay intact in a single 2-column cell
//!
//! When Mode 2027 is disabled (the default), all input passes straight through to
//! `alacritty_terminal::Term` for exact legacy `wcwidth` compatibility.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};

use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{
    Attr, CharsetIndex, ClearMode, CursorShape, CursorStyle, Handler, Hyperlink, KeyboardModes,
    KeyboardModesApplyBehavior, LineClearMode, Mode, ModifyOtherKeys, NamedPrivateMode,
    PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset, TabulationClearMode,
};
use parking_lot::Mutex;
use unicode_segmentation::GraphemeCursor;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::LineWidthAttr;

/// Upper bound on extra combining/ZWJ codepoints attached to a single terminal cell so
/// hostile combining-mark floods cannot grow cell memory or text-shaping work unboundedly.
const MAX_CLUSTER_EXTRA_CHARS: usize = 32;

/// Safe cap on Kitty keyboard mode stack depth, staying well below `alacritty_terminal`'s
/// internal 4096-entry limit (whose overflow path panics on an empty `title_stack`).
const MAX_SAFE_KBD_STACK_DEPTH: usize = 1024;

/// DEC private mode number for Left/Right Margin Mode (`DECLRMM`).
pub(crate) const DEC_MODE_LR_MARGINS: u16 = 69;

/// DEC private mode number for Unicode Core (grapheme clustering).
pub(crate) const DEC_MODE_UNICODE_CORE: u16 = 2027;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LastCellAnchor {
    line: Line,
    column: Column,
    width: u8,
    extra_count: u8,
}

/// Persistent grapheme-cluster, margin, `DECSCA` protection, and VT100 line-width state across chunks.
#[derive(Debug)]
pub(crate) struct GraphemeState {
    mode_2027: bool,
    cluster_buf: String,
    last_cell: Option<LastCellAnchor>,
    scroll_region: Option<(usize, usize)>,
    scroll_region_resize_gen: u64,
    declrmm: bool,
    lr_margins: Option<(usize, usize)>,
    lr_margins_resize_gen: u64,
    decsca_protected: bool,
    protected_cells: HashSet<(i32, usize)>,
    inactive_protected_cells: HashSet<(i32, usize)>,
    line_attrs: HashMap<i32, LineWidthAttr>,
    inactive_line_attrs: HashMap<i32, LineWidthAttr>,
    kbd_stack: Vec<KeyboardModes>,
    inactive_kbd_stack: Vec<KeyboardModes>,
    suppress_next_save_cursor: bool,
    primary_scrolled: i32,
    alt_scrolled: i32,
    width_cache: crate::fast_path::UnicodeWidthCache,
}

impl Default for GraphemeState {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphemeState {
    pub(crate) fn new() -> Self {
        Self {
            mode_2027: false,
            cluster_buf: String::with_capacity(32),
            last_cell: None,
            scroll_region: None,
            scroll_region_resize_gen: 0,
            declrmm: false,
            lr_margins: None,
            lr_margins_resize_gen: 0,
            decsca_protected: false,
            protected_cells: HashSet::new(),
            inactive_protected_cells: HashSet::new(),
            line_attrs: HashMap::new(),
            inactive_line_attrs: HashMap::new(),
            kbd_stack: Vec::new(),
            inactive_kbd_stack: Vec::new(),
            suppress_next_save_cursor: false,
            primary_scrolled: 0,
            alt_scrolled: 0,
            width_cache: crate::fast_path::UnicodeWidthCache::default(),
        }
    }

    pub(crate) fn set_suppress_next_save_cursor(&mut self, suppress: bool) {
        self.suppress_next_save_cursor = suppress;
    }

    /// Take exact top-edge scroll counts `(primary_scrolled, alt_scrolled)` accumulated during
    /// the current chunk.
    pub(crate) fn take_scrolled_lines(&mut self) -> (i32, i32) {
        let out = (self.primary_scrolled, self.alt_scrolled);
        self.primary_scrolled = 0;
        self.alt_scrolled = 0;
        out
    }

    fn record_scroll(&mut self, count: i32, on_alt_screen: bool) {
        if count <= 0 {
            return;
        }
        if on_alt_screen {
            self.alt_scrolled = self.alt_scrolled.saturating_add(count);
        } else {
            self.primary_scrolled = self.primary_scrolled.saturating_add(count);
        }
        // Shift protected cells and VT100 line attributes immediately in exact byte-stream order
        // so sequences arriving later in the same chunk (e.g. `CSI 2 J CSI H ESC # 3`) are never
        // retroactively shifted by an earlier scroll.
        if !self.protected_cells.is_empty() {
            let shifted: HashSet<(i32, usize)> = self
                .protected_cells
                .drain()
                .filter_map(|(l, c)| {
                    let nl = l - count;
                    (nl >= 0).then_some((nl, c))
                })
                .collect();
            self.protected_cells = shifted;
        }
        if !self.line_attrs.is_empty() {
            let shifted: HashMap<i32, LineWidthAttr> = self
                .line_attrs
                .drain()
                .filter_map(|(l, a)| {
                    let nl = l - count;
                    if on_alt_screen && nl < 0 {
                        None
                    } else {
                        Some((nl, a))
                    }
                })
                .collect();
            self.line_attrs = shifted;
        }
    }

    fn on_screen_swap(&mut self, entered_alt: bool) {
        std::mem::swap(&mut self.protected_cells, &mut self.inactive_protected_cells);
        std::mem::swap(&mut self.line_attrs, &mut self.inactive_line_attrs);
        std::mem::swap(&mut self.kbd_stack, &mut self.inactive_kbd_stack);
        if entered_alt {
            // Newly entered alternate screen starts erased with no protected cells or line attrs.
            self.protected_cells.clear();
            self.line_attrs.clear();
        } else {
            // Exiting alternate screen discards its transient protected cells and line attrs.
            self.inactive_protected_cells.clear();
            self.inactive_line_attrs.clear();
        }
    }

    #[inline]
    pub(crate) fn is_mode_2027(&self) -> bool {
        self.mode_2027
    }

    #[inline]
    pub(crate) fn has_protected_cells(&self) -> bool {
        !self.protected_cells.is_empty()
    }

    #[inline]
    pub(crate) fn has_line_attrs(&self) -> bool {
        !self.line_attrs.is_empty()
    }

    #[inline]
    pub(crate) fn width_cache_mut(&mut self) -> &mut crate::fast_path::UnicodeWidthCache {
        &mut self.width_cache
    }

    #[inline]
    pub(crate) fn record_scroll_from_fast_path(&mut self, count: i32, on_alt_screen: bool) {
        self.record_scroll(count, on_alt_screen);
    }

    #[cfg(test)]
    pub(crate) fn mode_2027(&self) -> bool {
        self.mode_2027
    }

    pub(crate) fn set_mode_2027(&mut self, enabled: bool) {
        self.mode_2027 = enabled;
        self.break_cluster();
    }

    pub(crate) fn set_scroll_region(&mut self, region: Option<(usize, usize)>, resize_gen: u64) {
        self.scroll_region = region;
        self.scroll_region_resize_gen = resize_gen;
    }

    /// Active 1-based `(top, bottom)` `DECSTBM` margins, automatically resetting to full screen
    /// `(1, screen_lines)` after a terminal resize or `RIS`/`DECSTR`.
    pub(crate) fn effective_scroll_region(
        &self,
        screen_lines: usize,
        current_resize_gen: u64,
    ) -> (usize, usize) {
        let lines = screen_lines.max(1);
        if self.scroll_region_resize_gen == current_resize_gen
            && let Some((top, bottom)) = self.scroll_region
        {
            let clamped_top = top.clamp(1, lines);
            let clamped_bottom = bottom.clamp(1, lines);
            if clamped_top < clamped_bottom {
                return (clamped_top, clamped_bottom);
            }
        }
        (1, lines)
    }

    pub(crate) fn declrmm(&self) -> bool {
        self.declrmm
    }

    pub(crate) fn set_declrmm(&mut self, enabled: bool) {
        self.declrmm = enabled;
        if !enabled {
            self.lr_margins = None;
        }
    }

    pub(crate) fn set_lr_margins(&mut self, margins: Option<(usize, usize)>, resize_gen: u64) {
        self.lr_margins = margins;
        self.lr_margins_resize_gen = resize_gen;
    }

    /// Active 1-based `(left, right)` `DECSLRM` margins when `DECLRMM` is enabled.
    pub(crate) fn effective_lr_margins(
        &self,
        cols: usize,
        current_resize_gen: u64,
    ) -> (usize, usize) {
        let cols = cols.max(1);
        if self.declrmm
            && self.lr_margins_resize_gen == current_resize_gen
            && let Some((left, right)) = self.lr_margins
        {
            let l = left.clamp(1, cols);
            let r = right.clamp(1, cols);
            if l < r {
                return (l, r);
            }
        }
        (1, cols)
    }

    pub(crate) fn decsca_protected(&self) -> bool {
        self.decsca_protected
    }

    pub(crate) fn set_decsca_protected(&mut self, protected: bool) {
        self.decsca_protected = protected;
    }

    pub(crate) fn is_cell_protected(&self, line: i32, col: usize) -> bool {
        !self.protected_cells.is_empty() && self.protected_cells.contains(&(line, col))
    }

    pub(crate) fn mark_cell_protection(&mut self, line: i32, col: usize, protected: bool) {
        if protected {
            if self.protected_cells.len() < 65_536 {
                self.protected_cells.insert((line, col));
            }
        } else if !self.protected_cells.is_empty() {
            self.protected_cells.remove(&(line, col));
        }
    }

    pub(crate) fn clear_protected_in_line(&mut self, line: i32) {
        if !self.protected_cells.is_empty() {
            self.protected_cells.retain(|&(l, _)| l != line);
        }
    }

    pub(crate) fn clear_protected_in_line_range(&mut self, line: i32, start_col: usize, end_col_excl: usize) {
        if !self.protected_cells.is_empty() {
            self.protected_cells
                .retain(|&(l, c)| !(l == line && c >= start_col && c < end_col_excl));
        }
    }

    pub(crate) fn clear_protected_lines_above(&mut self, line_excl: i32) {
        if !self.protected_cells.is_empty() {
            self.protected_cells.retain(|&(l, _)| l >= line_excl);
        }
    }

    pub(crate) fn clear_protected_lines_below(&mut self, line_excl: i32) {
        if !self.protected_cells.is_empty() {
            self.protected_cells.retain(|&(l, _)| l <= line_excl);
        }
    }

    pub(crate) fn clear_all_protected(&mut self) {
        self.protected_cells.clear();
    }

    pub(crate) fn set_line_attr(&mut self, line: i32, attr: LineWidthAttr) {
        if attr == LineWidthAttr::Single {
            self.line_attrs.remove(&line);
        } else {
            self.line_attrs.insert(line, attr);
        }
    }

    pub(crate) fn clear_line_attrs(&mut self) {
        self.line_attrs.clear();
    }

    pub(crate) fn clear_line_attrs_scrollback(&mut self) {
        if !self.line_attrs.is_empty() {
            self.line_attrs.retain(|&l, _| l >= 0);
        }
    }

    pub(crate) fn clear_line_attrs_range(&mut self, start_line: i32, end_line_excl: i32) {
        if !self.line_attrs.is_empty() {
            self.line_attrs
                .retain(|&l, _| l < start_line || l >= end_line_excl);
        }
    }

    pub(crate) fn line_attrs(&self) -> &HashMap<i32, LineWidthAttr> {
        &self.line_attrs
    }

    pub(crate) fn prune_history(&mut self, min_history_line: i32) {
        if !self.line_attrs.is_empty() {
            self.line_attrs.retain(|&l, _| l >= min_history_line);
        }
    }

    #[inline]
    pub(crate) fn break_cluster(&mut self) {
        self.cluster_buf.clear();
        self.last_cell = None;
    }

    pub(crate) fn reset_soft(&mut self) {
        self.mode_2027 = false;
        self.scroll_region = None;
        self.declrmm = false;
        self.lr_margins = None;
        self.decsca_protected = false;
        self.break_cluster();
    }

    pub(crate) fn reset_all(&mut self) {
        self.reset_soft();
        self.protected_cells.clear();
        self.inactive_protected_cells.clear();
        self.line_attrs.clear();
        self.inactive_line_attrs.clear();
        self.kbd_stack.clear();
        self.inactive_kbd_stack.clear();
        self.suppress_next_save_cursor = false;
        self.primary_scrolled = 0;
        self.alt_scrolled = 0;
    }
}

/// Compute the terminal cell width (1 or 2) of a non-empty extended grapheme cluster
/// under DEC Mode 2027 rules.
pub(crate) fn grapheme_cluster_width(cluster: &str) -> u8 {
    if cluster.is_empty() {
        return 0;
    }
    // Emoji Fitzpatrick skin-tone modifiers (`U+1F3FB..=U+1F3FF`) always promote their
    // grapheme cluster to emoji presentation (2 columns), including narrow base characters
    // like `☝🏽` (`U+261D U+1F3FD`) or `✌🏻` (`U+270C U+1F3FB`), unless explicitly narrowed
    // by Variation Selector 15 (`U+FE0E`).
    if cluster
        .chars()
        .any(|c| ('\u{1F3FB}'..='\u{1F3FF}').contains(&c))
        && !cluster.contains('\u{FE0E}')
    {
        return 2;
    }
    // `unicode-width` 0.2 implements Unicode 16/17 emoji presentation (VS16), text
    // presentation (VS15), emoji modifier sequences, regional indicator flag pairs,
    // keycap sequences, and ZWJ emoji ligatures directly on string slices.
    let w = UnicodeWidthStr::width(cluster);
    if w >= 2 { 2 } else { 1 }
}

/// Wrapper implementing `vte::ansi::Handler` over `alacritty_terminal::Term` with
/// DEC Mode 2027 UAX #29 grapheme clustering, `DECSTBM`/`DECLRMM` tracking, `DECSCA` protection,
/// `modifyOtherKeys`, and dynamic OSC color sync.
pub(crate) struct FjordTermHandler<'a, T: EventListener> {
    term: &'a mut Term<T>,
    grapheme: &'a mut GraphemeState,
    dynamic_colors: Option<&'a Mutex<Colors>>,
    modify_other_keys: Option<&'a AtomicU8>,
    resize_gen: u64,
}

impl<'a, T: EventListener> FjordTermHandler<'a, T> {
    #[cfg(test)]
    pub(crate) fn new(term: &'a mut Term<T>, grapheme: &'a mut GraphemeState) -> Self {
        Self::with_context(term, grapheme, None, None, 0)
    }

    pub(crate) fn with_context(
        term: &'a mut Term<T>,
        grapheme: &'a mut GraphemeState,
        dynamic_colors: Option<&'a Mutex<Colors>>,
        modify_other_keys: Option<&'a AtomicU8>,
        resize_gen: u64,
    ) -> Self {
        Self {
            term,
            grapheme,
            dynamic_colors,
            modify_other_keys,
            resize_gen,
        }
    }

    fn will_wrap_scroll_on_input(&self, char_w: usize) -> bool {
        if char_w == 0 || !self.term.mode().contains(TermMode::LINE_WRAP) {
            return false;
        }
        let (top, bottom) = self
            .grapheme
            .effective_scroll_region(self.term.screen_lines(), self.resize_gen);
        if top != 1 {
            return false;
        }
        let cursor = &self.term.grid().cursor;
        if cursor.point.line.0 as usize != bottom - 1 {
            return false;
        }
        let cols = self.term.columns();
        cursor.input_needs_wrap || (char_w == 2 && cursor.point.column.0 + 1 >= cols)
    }

    fn written_cell_after_input(&self, char_w: usize) -> (Line, Column) {
        let cursor = &self.term.grid().cursor;
        let written_col = if char_w == 1 {
            if cursor.input_needs_wrap {
                cursor.point.column
            } else {
                Column(cursor.point.column.0.saturating_sub(1))
            }
        } else if cursor.input_needs_wrap {
            Column(cursor.point.column.0.saturating_sub(1))
        } else {
            Column(cursor.point.column.0.saturating_sub(2))
        };
        (cursor.point.line, written_col)
    }

    fn start_new_cluster(&mut self, c: char) {
        let char_w = match UnicodeWidthChar::width(c) {
            Some(w) => w,
            None => return,
        };

        // Standalone zero-width codepoint with no open anchor: pass through to Term.
        if char_w == 0 {
            self.grapheme.break_cluster();
            self.term.input(c);
            return;
        }

        let scrolled = self.will_wrap_scroll_on_input(char_w);
        let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        self.term.input(c);
        if scrolled {
            self.grapheme.record_scroll(1, on_alt);
        }

        let cols = self.term.columns();
        let (written_line, written_col) = self.written_cell_after_input(char_w);

        if written_col.0 < cols && self.term.grid()[written_line][written_col].c == c {
            let actual_w = if self.term.grid()[written_line][written_col]
                .flags
                .contains(Flags::WIDE_CHAR)
            {
                2
            } else {
                1
            };
            self.grapheme.cluster_buf.clear();
            self.grapheme.cluster_buf.push(c);
            self.grapheme.last_cell = Some(LastCellAnchor {
                line: written_line,
                column: written_col,
                width: actual_w,
                extra_count: 0,
            });
        } else {
            self.grapheme.break_cluster();
        }
    }

    /// Promote an open width-1 cell at `anchor` to width-2 (e.g. `🇸` + `🇪` -> `🇸🇪`,
    /// `⚠` + `VS16` -> `⚠️`, `1` + `VS16` + `U+20E3` -> `1️⃣`).
    fn widen_last_cell_to_2(&mut self, anchor: &mut LastCellAnchor) {
        let cols = self.term.columns();
        if cols < 2 {
            return;
        }
        let line = anchor.line;
        let col = anchor.column;

        if col.0 + 1 < cols {
            // Room on the current row: optionally shift in INSERT mode, then mark WIDE_CHAR + spacer.
            let insert_mode = self.term.mode().contains(TermMode::INSERT);
            let grid = self.term.grid_mut();
            if insert_mode && col.0 + 2 < cols {
                let row = &mut grid[line][..];
                for i in (col.0 + 1..cols - 1).rev() {
                    row.swap(i, i + 1);
                }
            }
            let spacer_col = Column(col.0 + 1);
            // If overwriting the left half of an existing wide char at `col + 1`, clear its
            // trailing spacer at `col + 2` so no orphaned `WIDE_CHAR_SPACER` remains.
            if col.0 + 2 < cols
                && grid[line][spacer_col].flags.contains(Flags::WIDE_CHAR)
                && grid[line][Column(col.0 + 2)]
                    .flags
                    .contains(Flags::WIDE_CHAR_SPACER)
            {
                let bg_tpl = grid.cursor.template.bg;
                grid[line][Column(col.0 + 2)] = Cell {
                    bg: bg_tpl,
                    ..Cell::default()
                };
            }
            let bg = grid[line][col].bg;
            grid[line][col].flags.insert(Flags::WIDE_CHAR);

            grid[line][spacer_col] = Cell {
                bg,
                flags: Flags::WIDE_CHAR_SPACER,
                ..Cell::default()
            };

            if col.0 + 2 < cols {
                grid.cursor.point = alacritty_terminal::index::Point::new(line, Column(col.0 + 2));
                grid.cursor.input_needs_wrap = false;
            } else {
                grid.cursor.point = alacritty_terminal::index::Point::new(line, Column(cols - 1));
                grid.cursor.input_needs_wrap = true;
            }
            if self.grapheme.decsca_protected() || !self.grapheme.protected_cells.is_empty() {
                let prot = self.grapheme.is_cell_protected(line.0, col.0);
                self.grapheme.mark_cell_protection(line.0, col.0 + 1, prot);
            }
            anchor.width = 2;
        } else if self.term.mode().contains(TermMode::LINE_WRAP) {
            // Width-1 base landed on the very last column (`cols - 1`): move the widened cluster
            // cleanly onto column 0 of the next line with a `LEADING_WIDE_CHAR_SPACER` + `WRAPLINE`.
            let was_protected = self.grapheme.is_cell_protected(line.0, col.0);
            if was_protected {
                self.grapheme.mark_cell_protection(line.0, col.0, false);
            }
            let mut moved = self.term.grid()[line][col].clone();
            moved.flags.insert(Flags::WIDE_CHAR);
            let moved_bg = moved.bg;

            {
                let grid = self.term.grid_mut();
                let bg = grid.cursor.template.bg;
                grid[line][col] = Cell {
                    bg,
                    flags: Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE,
                    ..Cell::default()
                };
            }

            let (top, bottom) = self
                .grapheme
                .effective_scroll_region(self.term.screen_lines(), self.resize_gen);
            let scrolled = top == 1 && (line.0 as usize) == bottom - 1;
            let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
            self.term.grid_mut().cursor.input_needs_wrap = false;
            self.term.linefeed();
            self.term.carriage_return();
            if scrolled {
                self.grapheme.record_scroll(1, on_alt);
            }

            let new_line = self.term.grid().cursor.point.line;
            let grid = self.term.grid_mut();
            grid[new_line][Column(0)] = moved;

            grid[new_line][Column(1)] = Cell {
                bg: moved_bg,
                flags: Flags::WIDE_CHAR_SPACER,
                ..Cell::default()
            };

            if cols > 2 {
                grid.cursor.point = alacritty_terminal::index::Point::new(new_line, Column(2));
                grid.cursor.input_needs_wrap = false;
            } else {
                grid.cursor.point = alacritty_terminal::index::Point::new(new_line, Column(1));
                grid.cursor.input_needs_wrap = true;
            }
            if was_protected {
                self.grapheme.mark_cell_protection(new_line.0, 0, true);
                self.grapheme.mark_cell_protection(new_line.0, 1, true);
            }

            anchor.line = new_line;
            anchor.column = Column(0);
            anchor.width = 2;
        }
    }

    /// Narrow an open width-2 cell at `anchor` back to width-1 (e.g. `⚡` + `VS15` -> `⚡︎`).
    fn narrow_last_cell_to_1(&mut self, anchor: &mut LastCellAnchor) {
        let cols = self.term.columns();
        let line = anchor.line;
        let col = anchor.column;
        let grid = self.term.grid_mut();

        grid[line][col].flags.remove(Flags::WIDE_CHAR);
        if col.0 + 1 < cols && grid[line][Column(col.0 + 1)].flags.contains(Flags::WIDE_CHAR_SPACER) {
            let bg = grid.cursor.template.bg;
            grid[line][Column(col.0 + 1)] = Cell {
                bg,
                ..Cell::default()
            };
            grid.cursor.point = alacritty_terminal::index::Point::new(line, Column(col.0 + 1));
            grid.cursor.input_needs_wrap = false;
        }
        anchor.width = 1;
    }
}

impl<T: EventListener> Handler for FjordTermHandler<'_, T> {
    #[inline]
    fn input(&mut self, c: char) {
        let track_protection =
            self.grapheme.decsca_protected() || !self.grapheme.protected_cells.is_empty();
        let pre_pt = if track_protection {
            Some(self.term.grid().cursor.point)
        } else {
            None
        };

        if !self.grapheme.mode_2027 {
            let char_w = if c.is_ascii() {
                1
            } else {
                UnicodeWidthChar::width(c).unwrap_or(0)
            };
            let scrolled = if char_w == 1 && !self.term.grid().cursor.input_needs_wrap {
                false
            } else {
                self.will_wrap_scroll_on_input(char_w)
            };
            if scrolled {
                let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
                self.term.input(c);
                self.grapheme.record_scroll(1, on_alt);
            } else {
                self.term.input(c);
            }
            if pre_pt.is_some() && char_w > 0 {
                let cols = self.term.columns();
                let (written_line, written_col) = self.written_cell_after_input(char_w);
                if written_col.0 < cols {
                    let prot = self.grapheme.decsca_protected();
                    self.grapheme
                        .mark_cell_protection(written_line.0, written_col.0, prot);
                    if self.term.grid()[written_line][written_col]
                        .flags
                        .contains(Flags::WIDE_CHAR)
                        && written_col.0 + 1 < cols
                    {
                        self.grapheme
                            .mark_cell_protection(written_line.0, written_col.0 + 1, prot);
                    }
                }
            }
            return;
        }

        // Ultra-fast path: printable ASCII following printable ASCII never forms a multi-codepoint
        // extended grapheme cluster (`\r`/`\n` are routed via control handlers, never `input`).
        if c.is_ascii()
            && !self.grapheme.cluster_buf.is_empty()
            && self
                .grapheme
                .cluster_buf
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii)
        {
            self.start_new_cluster(c);
            if track_protection
                && let Some(anchor) = self.grapheme.last_cell
            {
                let prot = self.grapheme.decsca_protected();
                self.grapheme
                    .mark_cell_protection(anchor.line.0, anchor.column.0, prot);
            }
            return;
        }

        if let Some(mut anchor) = self.grapheme.last_cell {
            let prev_len = self.grapheme.cluster_buf.len();
            self.grapheme.cluster_buf.push(c);
            let total_len = self.grapheme.cluster_buf.len();

            let mut cursor = GraphemeCursor::new(prev_len, total_len, true);
            let extends_cluster = matches!(cursor.is_boundary(&self.grapheme.cluster_buf, 0), Ok(false));

            if extends_cluster {
                let desired_w = grapheme_cluster_width(&self.grapheme.cluster_buf);
                let line_in_bounds = anchor.line.0 >= 0
                    && (anchor.line.0 as usize) < self.term.screen_lines()
                    && anchor.column.0 < self.term.columns();
                if line_in_bounds {
                    if (anchor.extra_count as usize) < MAX_CLUSTER_EXTRA_CHARS {
                        self.term.grid_mut()[anchor.line][anchor.column].push_zerowidth(c);
                        anchor.extra_count = anchor.extra_count.saturating_add(1);
                    }
                    if desired_w == 2 && anchor.width == 1 {
                        self.widen_last_cell_to_2(&mut anchor);
                    } else if desired_w == 1 && anchor.width == 2 {
                        self.narrow_last_cell_to_1(&mut anchor);
                    }
                    self.grapheme.last_cell = Some(anchor);
                    return;
                }
            }
            // Did not extend the open cluster — revert `cluster_buf` and start fresh with `c`.
            self.grapheme.cluster_buf.truncate(prev_len);
        }

        self.start_new_cluster(c);
        if let Some(anchor) = self.grapheme.last_cell
            && (self.grapheme.decsca_protected() || !self.grapheme.protected_cells.is_empty())
        {
            let prot = self.grapheme.decsca_protected();
            self.grapheme
                .mark_cell_protection(anchor.line.0, anchor.column.0, prot);
            if anchor.width == 2 {
                self.grapheme
                    .mark_cell_protection(anchor.line.0, anchor.column.0 + 1, prot);
            }
        }
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        self.grapheme.break_cluster();
        if mode == PrivateMode::Unknown(DEC_MODE_UNICODE_CORE) {
            self.grapheme.set_mode_2027(true);
            return;
        }
        if mode == PrivateMode::Unknown(DEC_MODE_LR_MARGINS) {
            self.grapheme.set_declrmm(true);
            return;
        }
        let was_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        self.term.set_private_mode(mode);
        let is_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if was_alt != is_alt {
            self.grapheme.on_screen_swap(is_alt);
        }
        if matches!(mode, PrivateMode::Named(NamedPrivateMode::ColumnMode)) {
            self.grapheme.clear_all_protected();
            self.grapheme.clear_line_attrs();
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        self.grapheme.break_cluster();
        if mode == PrivateMode::Unknown(DEC_MODE_UNICODE_CORE) {
            self.grapheme.set_mode_2027(false);
            return;
        }
        if mode == PrivateMode::Unknown(DEC_MODE_LR_MARGINS) {
            self.grapheme.set_declrmm(false);
            return;
        }
        let was_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        self.term.unset_private_mode(mode);
        let is_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if was_alt != is_alt {
            self.grapheme.on_screen_swap(is_alt);
        }
        if matches!(mode, PrivateMode::Named(NamedPrivateMode::ColumnMode)) {
            self.grapheme.clear_all_protected();
            self.grapheme.clear_line_attrs();
        }
    }

    fn report_private_mode(&mut self, mode: PrivateMode) {
        if mode == PrivateMode::Unknown(DEC_MODE_UNICODE_CORE)
            || mode == PrivateMode::Unknown(DEC_MODE_LR_MARGINS)
        {
            // Authoritatively answered by `ProtocolInterceptor` in exact byte-stream order.
            return;
        }
        self.term.report_private_mode(mode);
    }

    fn reset_state(&mut self) {
        self.grapheme.reset_all();
        if let Some(mok) = self.modify_other_keys {
            mok.store(0, Ordering::Release);
        }
        self.term.reset_state();
    }

    // --- Pure delegation for all remaining `vte::ansi::Handler` methods ---

    fn set_title(&mut self, title: Option<String>) {
        self.term.set_title(title);
    }
    fn set_cursor_style(&mut self, style: Option<CursorStyle>) {
        self.term.set_cursor_style(style);
    }
    fn set_cursor_shape(&mut self, shape: CursorShape) {
        self.term.set_cursor_shape(shape);
    }
    fn goto(&mut self, line: i32, col: usize) {
        self.grapheme.break_cluster();
        if self.grapheme.declrmm() && self.term.mode().contains(TermMode::ORIGIN) {
            let (left, right) = self
                .grapheme
                .effective_lr_margins(self.term.columns(), self.resize_gen);
            let target_col = (left - 1 + col).min(right - 1);
            self.term.goto(line, target_col);
        } else {
            self.term.goto(line, col);
        }
    }
    fn goto_line(&mut self, line: i32) {
        self.grapheme.break_cluster();
        self.term.goto_line(line);
    }
    fn goto_col(&mut self, col: usize) {
        self.grapheme.break_cluster();
        if self.grapheme.declrmm() && self.term.mode().contains(TermMode::ORIGIN) {
            let (left, right) = self
                .grapheme
                .effective_lr_margins(self.term.columns(), self.resize_gen);
            let target_col = (left - 1 + col).min(right - 1);
            self.term.goto_col(target_col);
        } else {
            self.term.goto_col(col);
        }
    }
    fn insert_blank(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.insert_blank(count);
    }
    fn move_up(&mut self, rows: usize) {
        self.grapheme.break_cluster();
        self.term.move_up(rows);
    }
    fn move_down(&mut self, rows: usize) {
        self.grapheme.break_cluster();
        self.term.move_down(rows);
    }
    fn identify_terminal(&mut self, intermediate: Option<char>) {
        self.term.identify_terminal(intermediate);
    }
    fn device_status(&mut self, arg: usize) {
        self.term.device_status(arg);
    }
    fn move_forward(&mut self, cols: usize) {
        self.grapheme.break_cluster();
        self.term.move_forward(cols);
    }
    fn move_backward(&mut self, cols: usize) {
        self.grapheme.break_cluster();
        self.term.move_backward(cols);
    }
    fn move_down_and_cr(&mut self, rows: usize) {
        self.grapheme.break_cluster();
        self.term.move_down_and_cr(rows);
    }
    fn move_up_and_cr(&mut self, rows: usize) {
        self.grapheme.break_cluster();
        self.term.move_up_and_cr(rows);
    }
    fn put_tab(&mut self, count: u16) {
        self.grapheme.break_cluster();
        self.term.put_tab(count);
    }
    fn backspace(&mut self) {
        self.grapheme.break_cluster();
        self.term.backspace();
    }
    fn carriage_return(&mut self) {
        self.grapheme.break_cluster();
        if self.grapheme.declrmm() {
            let (left, _) = self
                .grapheme
                .effective_lr_margins(self.term.columns(), self.resize_gen);
            let left_idx = left - 1;
            let cur_col = self.term.grid().cursor.point.column.0;
            if cur_col >= left_idx || self.term.mode().contains(TermMode::ORIGIN) {
                self.term.goto_col(left_idx);
                return;
            }
        }
        self.term.carriage_return();
    }
    fn linefeed(&mut self) {
        self.grapheme.break_cluster();
        // Per VT100/ECMA-48, LF/IND clears any pending-wrap state so the next printable
        // character on the destination row does not trigger a spurious second wrap.
        self.term.grid_mut().cursor.input_needs_wrap = false;
        let (top, bottom) = self
            .grapheme
            .effective_scroll_region(self.term.screen_lines(), self.resize_gen);
        let cur_line = self.term.grid().cursor.point.line.0;
        let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if top == 1 && cur_line >= 0 && (cur_line as usize) == bottom - 1 {
            self.grapheme.record_scroll(1, on_alt);
        }
        self.term.linefeed();
    }
    fn bell(&mut self) {
        self.term.bell();
    }
    fn substitute(&mut self) {
        self.grapheme.break_cluster();
        self.term.substitute();
    }
    fn newline(&mut self) {
        self.grapheme.break_cluster();
        self.term.grid_mut().cursor.input_needs_wrap = false;
        let (top, bottom) = self
            .grapheme
            .effective_scroll_region(self.term.screen_lines(), self.resize_gen);
        let cur_line = self.term.grid().cursor.point.line.0;
        let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if top == 1 && cur_line >= 0 && (cur_line as usize) == bottom - 1 {
            self.grapheme.record_scroll(1, on_alt);
        }
        self.term.newline();
    }
    fn set_horizontal_tabstop(&mut self) {
        self.term.set_horizontal_tabstop();
    }
    fn scroll_up(&mut self, count: usize) {
        self.grapheme.break_cluster();
        let (top, bottom) = self
            .grapheme
            .effective_scroll_region(self.term.screen_lines(), self.resize_gen);
        let on_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if top == 1 && count > 0 {
            let max_region = (bottom - top + 1) as i32;
            let eff = (count.min(max_region as usize)) as i32;
            self.grapheme.record_scroll(eff, on_alt);
        }
        self.term.scroll_up(count);
    }
    fn scroll_down(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.scroll_down(count);
    }
    fn insert_blank_lines(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.insert_blank_lines(count);
    }
    fn delete_lines(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.delete_lines(count);
    }
    fn erase_chars(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.erase_chars(count);
    }
    fn delete_chars(&mut self, count: usize) {
        self.grapheme.break_cluster();
        self.term.delete_chars(count);
    }
    fn move_backward_tabs(&mut self, count: u16) {
        self.grapheme.break_cluster();
        self.term.move_backward_tabs(count);
    }
    fn move_forward_tabs(&mut self, count: u16) {
        self.grapheme.break_cluster();
        self.term.move_forward_tabs(count);
    }
    fn save_cursor_position(&mut self) {
        if self.grapheme.suppress_next_save_cursor {
            self.grapheme.suppress_next_save_cursor = false;
            return;
        }
        self.term.save_cursor_position();
    }
    fn restore_cursor_position(&mut self) {
        self.grapheme.break_cluster();
        self.term.restore_cursor_position();
    }
    fn clear_line(&mut self, mode: LineClearMode) {
        self.grapheme.break_cluster();
        let pt = self.term.grid().cursor.point;
        let line = pt.line.0;
        let col = pt.column.0;
        let cols = self.term.columns();
        match mode {
            LineClearMode::All => {
                self.grapheme.clear_protected_in_line(line);
                self.grapheme.set_line_attr(line, LineWidthAttr::Single);
            }
            LineClearMode::Right => {
                self.grapheme.clear_protected_in_line_range(line, col, cols);
            }
            LineClearMode::Left => {
                self.grapheme
                    .clear_protected_in_line_range(line, 0, col.saturating_add(1).min(cols));
            }
        }
        self.term.clear_line(mode);
    }
    fn clear_screen(&mut self, mode: ClearMode) {
        self.grapheme.break_cluster();
        let pt = self.term.grid().cursor.point;
        let line = pt.line.0;
        let col = pt.column.0;
        let cols = self.term.columns();
        let screen_lines = self.term.screen_lines() as i32;
        match mode {
            ClearMode::All => {
                self.grapheme.clear_all_protected();
                self.grapheme.clear_line_attrs();
                if !self.term.mode().contains(TermMode::ALT_SCREEN) {
                    // `alacritty_terminal`'s `clear_viewport()` scrolls the visible non-empty
                    // viewport into scrollback; record exact scrolled count so metadata stays aligned
                    // even when history is already at its ring-buffer cap.
                    let prev_history = self.term.history_size();
                    let last_occupied = (0..screen_lines)
                        .rev()
                        .find(|&l| {
                            let row = &self.term.grid()[Line(l)];
                            (0..cols).any(|c| {
                                let cell = &row[Column(c)];
                                cell.c != ' '
                                    || cell.bg != alacritty_terminal::vte::ansi::Color::Named(alacritty_terminal::vte::ansi::NamedColor::Background)
                                    || !cell.flags.is_empty()
                            })
                        })
                        .map_or(0, |l| l + 1);
                    self.term.clear_screen(mode);
                    let new_history = self.term.history_size();
                    let delta = if new_history > prev_history {
                        (new_history - prev_history) as i32
                    } else {
                        last_occupied
                    };
                    self.grapheme.record_scroll(delta, false);
                    return;
                }
            }
            ClearMode::Above => {
                // Work around `alacritty_terminal 0.26`'s off-by-one (`if cursor.line > 1`)
                // which skips erasing row 0 when the cursor is on row 1.
                if pt.line == Line(1) {
                    let bg = self.term.grid().cursor.template.bg;
                    for cell in &mut self.term.grid_mut()[Line(0)][..] {
                        *cell = Cell {
                            bg,
                            ..Cell::default()
                        };
                    }
                }
                self.grapheme.clear_protected_lines_above(line);
                self.grapheme
                    .clear_protected_in_line_range(line, 0, col.saturating_add(1).min(cols));
                self.grapheme.clear_line_attrs_range(0, line);
            }
            ClearMode::Below => {
                self.grapheme.clear_protected_in_line_range(line, col, cols);
                self.grapheme.clear_protected_lines_below(line);
                self.grapheme
                    .clear_line_attrs_range(line + 1, screen_lines);
            }
            ClearMode::Saved => {
                self.grapheme.clear_line_attrs_scrollback();
            }
        }
        self.term.clear_screen(mode);
    }
    fn clear_tabs(&mut self, mode: TabulationClearMode) {
        self.term.clear_tabs(mode);
    }
    fn set_tabs(&mut self, interval: u16) {
        self.term.set_tabs(interval);
    }
    fn reverse_index(&mut self) {
        self.grapheme.break_cluster();
        self.term.grid_mut().cursor.input_needs_wrap = false;
        self.term.reverse_index();
    }
    fn terminal_attribute(&mut self, attr: Attr) {
        self.grapheme.break_cluster();
        self.term.terminal_attribute(attr);
    }
    fn set_mode(&mut self, mode: Mode) {
        self.grapheme.break_cluster();
        self.term.set_mode(mode);
    }
    fn unset_mode(&mut self, mode: Mode) {
        self.grapheme.break_cluster();
        self.term.unset_mode(mode);
    }
    fn report_mode(&mut self, mode: Mode) {
        self.term.report_mode(mode);
    }
    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        self.grapheme.break_cluster();
        let screen_lines = self.term.screen_lines();
        let effective_bottom = bottom.unwrap_or(screen_lines);
        if top >= 1 && top < effective_bottom {
            let clamped_top = top.min(screen_lines);
            let clamped_bottom = effective_bottom.min(screen_lines);
            if clamped_top < clamped_bottom {
                self.grapheme
                    .set_scroll_region(Some((clamped_top, clamped_bottom)), self.resize_gen);
            }
        }
        self.term.set_scrolling_region(top, bottom);
    }
    fn set_keypad_application_mode(&mut self) {
        self.term.set_keypad_application_mode();
    }
    fn unset_keypad_application_mode(&mut self) {
        self.term.unset_keypad_application_mode();
    }
    fn set_active_charset(&mut self, index: CharsetIndex) {
        self.grapheme.break_cluster();
        self.term.set_active_charset(index);
    }
    fn configure_charset(&mut self, index: CharsetIndex, charset: StandardCharset) {
        self.grapheme.break_cluster();
        self.term.configure_charset(index, charset);
    }
    fn set_color(&mut self, index: usize, color: Rgb) {
        if let Some(colors) = self.dynamic_colors {
            colors.lock()[index] = Some(color);
        }
        self.term.set_color(index, color);
    }
    fn dynamic_color_sequence(&mut self, prefix: String, index: usize, terminator: &str) {
        self.term.dynamic_color_sequence(prefix, index, terminator);
    }
    fn reset_color(&mut self, index: usize) {
        if let Some(colors) = self.dynamic_colors {
            colors.lock()[index] = None;
        }
        self.term.reset_color(index);
    }
    fn clipboard_store(&mut self, clipboard: u8, base64: &[u8]) {
        self.term.clipboard_store(clipboard, base64);
    }
    fn clipboard_load(&mut self, clipboard: u8, terminator: &str) {
        self.term.clipboard_load(clipboard, terminator);
    }
    fn decaln(&mut self) {
        self.grapheme.break_cluster();
        self.term.decaln();
    }
    fn push_title(&mut self) {
        self.term.push_title();
    }
    fn pop_title(&mut self) {
        self.term.pop_title();
    }
    fn text_area_size_pixels(&mut self) {
        self.term.text_area_size_pixels();
    }
    fn text_area_size_chars(&mut self) {
        self.term.text_area_size_chars();
    }
    fn set_hyperlink(&mut self, hyperlink: Option<Hyperlink>) {
        self.grapheme.break_cluster();
        self.term.set_hyperlink(hyperlink);
    }
    fn report_keyboard_mode(&mut self) {
        self.term.report_keyboard_mode();
    }
    fn push_keyboard_mode(&mut self, mode: KeyboardModes) {
        if self.grapheme.kbd_stack.len() >= MAX_SAFE_KBD_STACK_DEPTH {
            // Evict the oldest entry and rebuild `alacritty_terminal`'s stack so it never hits
            // `alacritty_terminal 0.26`'s 4096-entry overflow panic (`title_stack.remove(0)`).
            self.grapheme.kbd_stack.remove(0);
            self.grapheme.kbd_stack.push(mode);
            self.term.pop_keyboard_modes(u16::MAX);
            for &entry in &self.grapheme.kbd_stack {
                self.term.push_keyboard_mode(entry);
            }
            return;
        }
        self.grapheme.kbd_stack.push(mode);
        self.term.push_keyboard_mode(mode);
    }
    fn pop_keyboard_modes(&mut self, to_pop: u16) {
        let new_len = self.grapheme.kbd_stack.len().saturating_sub(to_pop as usize);
        self.grapheme.kbd_stack.truncate(new_len);
        self.term.pop_keyboard_modes(to_pop);
    }
    fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        self.term.set_keyboard_mode(mode, behavior);
    }
    fn set_modify_other_keys(&mut self, mode: ModifyOtherKeys) {
        if let Some(mok) = self.modify_other_keys {
            let level = match mode {
                ModifyOtherKeys::Reset => 0,
                ModifyOtherKeys::EnableExceptWellDefined => 1,
                ModifyOtherKeys::EnableAll => 2,
            };
            mok.store(level, Ordering::Release);
        }
        self.term.set_modify_other_keys(mode);
    }
    fn report_modify_other_keys(&mut self) {
        self.term.report_modify_other_keys();
    }
    fn set_scp(&mut self, char_path: ScpCharPath, update_mode: ScpUpdateMode) {
        self.grapheme.break_cluster();
        self.term.set_scp(char_path, update_mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alacritty_terminal::event::VoidListener;
    use alacritty_terminal::term::Config;
    use alacritty_terminal::vte::ansi::Processor;

    struct TestSize {
        cols: usize,
        rows: usize,
    }
    impl Dimensions for TestSize {
        fn total_lines(&self) -> usize {
            self.rows
        }
        fn screen_lines(&self) -> usize {
            self.rows
        }
        fn columns(&self) -> usize {
            self.cols
        }
    }

    fn make_term(cols: usize, rows: usize) -> Term<VoidListener> {
        Term::new(Config::default(), &TestSize { cols, rows }, VoidListener)
    }

    fn cell_cluster(term: &Term<VoidListener>, line: i32, col: usize) -> String {
        let cell = &term.grid()[Line(line)][Column(col)];
        let mut s = String::new();
        s.push(cell.c);
        if let Some(zw) = cell.zerowidth() {
            for &ch in zw {
                s.push(ch);
            }
        }
        s
    }

    #[test]
    fn mode_2027_clusters_zwj_flags_skin_tones_keycaps_and_variation_selectors() {
        let mut term = make_term(40, 6);
        let mut parser: Processor = Processor::new();
        let mut grapheme = GraphemeState::new();

        // Enable DEC Mode 2027.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, b"\x1b[?2027h");
        }
        assert!(grapheme.mode_2027());

        // 1. ZWJ family emoji (`👨‍👩‍👧‍👦`) -> 1 atomic 2-column cell, cursor advances by 2.
        let family = "👨‍👩‍👧‍👦";
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, format!("{family}X").as_bytes());
        }
        assert_eq!(cell_cluster(&term, 0, 0), family);
        assert!(term.grid()[Line(0)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert!(term.grid()[Line(0)][Column(1)].flags.contains(Flags::WIDE_CHAR_SPACER));
        assert_eq!(term.grid()[Line(0)][Column(2)].c, 'X');
        assert_eq!(term.grid().cursor.point.column, Column(3));

        // 2. Regional indicator flag pair (`🇸🇪🇺🇸`) -> 2 cols + 2 cols.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\r\n🇸🇪🇺🇸Y".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 1, 0), "🇸🇪");
        assert!(term.grid()[Line(1)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(cell_cluster(&term, 1, 2), "🇺🇸");
        assert!(term.grid()[Line(1)][Column(2)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(term.grid()[Line(1)][Column(4)].c, 'Y');

        // 3. Skin tone modifier (`👍🏽`) -> 1 atomic 2-column cell.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\r\n👍🏽Z".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 2, 0), "👍🏽");
        assert!(term.grid()[Line(2)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(term.grid()[Line(2)][Column(2)].c, 'Z');

        // 4. VS16 emoji promotion (`⚠️` = U+26A0 + U+FE0F) -> promoted from 1 col to 2 cols.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\r\n\u{26A0}\u{FE0F}A".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 3, 0), "\u{26A0}\u{FE0F}");
        assert!(term.grid()[Line(3)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert!(term.grid()[Line(3)][Column(1)].flags.contains(Flags::WIDE_CHAR_SPACER));
        assert_eq!(term.grid()[Line(3)][Column(2)].c, 'A');

        // 5. VS15 text narrowing (`⚡︎` = U+26A1 + U+FE0E) -> narrowed from 2 cols to 1 col.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\r\n\u{26A1}\u{FE0E}B".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 4, 0), "\u{26A1}\u{FE0E}");
        assert!(!term.grid()[Line(4)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(term.grid()[Line(4)][Column(1)].c, 'B');

        // 6. Keycap sequence (`1️⃣` = '1' + U+FE0F + U+20E3) -> promoted to 2 cols.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\r\n1\u{FE0F}\u{20E3}C".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 5, 0), "1\u{FE0F}\u{20E3}");
        assert!(term.grid()[Line(5)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(term.grid()[Line(5)][Column(2)].c, 'C');
    }

    #[test]
    fn mode_2027_handles_split_chunks_last_column_wrap_and_zalgo_cap() {
        let mut term = make_term(6, 4);
        let mut parser: Processor = Processor::new();
        let mut grapheme = GraphemeState::new();

        // Feed a ZWJ cluster split across two separate chunks.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\x1b[?2027h👨\u{200D}".as_bytes());
        }
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "💻!".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 0, 0), "👨‍💻");
        assert_eq!(term.grid()[Line(0)][Column(2)].c, '!');

        // Widening a 1-col base at the very last column (`cols - 1` = 5) wraps cleanly onto row 1.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "ab🇸🇪".as_bytes());
        }
        assert!(
            term.grid()[Line(0)][Column(5)]
                .flags
                .contains(Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE)
        );
        assert_eq!(cell_cluster(&term, 1, 0), "🇸🇪");
        assert!(term.grid()[Line(1)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert_eq!(term.grid().cursor.point, alacritty_terminal::index::Point::new(Line(1), Column(2)));

        // Zalgo combining-mark flood is bounded by MAX_CLUSTER_EXTRA_CHARS.
        let mut zalgo = String::from("\r\ne");
        for _ in 0..200 {
            zalgo.push('\u{0301}');
        }
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, zalgo.as_bytes());
        }
        assert_eq!(
            term.grid()[Line(2)][Column(0)]
                .zerowidth()
                .map_or(0, |z| z.len()),
            MAX_CLUSTER_EXTRA_CHARS
        );

        // RIS (`ESC c`) resets Mode 2027 back to disabled.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, b"\x1bc");
        }
        assert!(!grapheme.mode_2027());
    }

    #[test]
    fn skin_tone_modifier_widens_narrow_base_and_clears_overwritten_wide_spacer() {
        let mut term = make_term(10, 3);
        let mut parser: Processor = Processor::new();
        let mut grapheme = GraphemeState::new();

        // Narrow base emoji (`☝` U+261D) + Fitzpatrick skin tone (`🏽` U+1F3FD) -> 2 columns.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\x1b[?2027h\u{261D}\u{1F3FD}Z".as_bytes());
        }
        assert_eq!(cell_cluster(&term, 0, 0), "\u{261D}\u{1F3FD}");
        assert!(term.grid()[Line(0)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert!(term.grid()[Line(0)][Column(1)].flags.contains(Flags::WIDE_CHAR_SPACER));
        assert_eq!(term.grid()[Line(0)][Column(2)].c, 'Z');

        // Overwrite col 0 with a 1-col base that widens into col 1 where a wide char (`日`) starts:
        // col 2 must NOT remain an orphaned WIDE_CHAR_SPACER.
        {
            let mut h = FjordTermHandler::new(&mut term, &mut grapheme);
            parser.advance(&mut h, "\x1b[2;1Ha日b\x1b[2;1H\u{26A0}\u{FE0F}".as_bytes());
        }
        assert!(term.grid()[Line(1)][Column(0)].flags.contains(Flags::WIDE_CHAR));
        assert!(term.grid()[Line(1)][Column(1)].flags.contains(Flags::WIDE_CHAR_SPACER));
        assert!(
            !term.grid()[Line(1)][Column(2)]
                .flags
                .contains(Flags::WIDE_CHAR_SPACER),
            "widening over an existing wide char must clear its orphaned trailing spacer"
        );
    }
}
