//! High-throughput Ground-state bulk VT processor layered cleanly over `alacritty_terminal::Term`.
//!
//! Preserves 100% full terminal emulation semantics (scrollback history, `DECSTBM` scroll regions,
//! `DECAWM` line wrapping, wide-character edge cleanup, zero-width combining marks, SGR colors
//! and attributes, cursor positioning, and line erases) while bypassing per-byte `vte` state
//! dispatch, duplicate `wcwidth` lookups, and unused damage tracking on hot text and CSI streams.
//!
//! Any sequence outside the verified fast-path subset (`OSC`, `DCS`, `APC`, `DECSC`/`DECRC`,
//! private modes other than `DEC 2026`, `SGR` subparameters, `DECSCA`, `DEC 2027`, `DECLRMM`,
//! non-ASCII charsets, `IRM`, `LNM`, `DECOM`, `VI` mode, active selection, or active `OSC 8`
//! hyperlinks) returns the exact unconsumed byte offset so `vte::ansi::Processor` and
//! `InlineExtState` handle it with zero divergence.

use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::{Charsets, Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor, Rgb};
use unicode_width::UnicodeWidthChar;

use crate::grapheme::GraphemeState;

/// Direct-mapped L1 cache for `UnicodeWidthChar::width` lookups (`1024` entries = `8 KiB`).
/// Stores `(codepoint, width)` where `width == 255` represents `None` (control / non-printable).
#[derive(Debug, Clone)]
pub(crate) struct UnicodeWidthCache {
    entries: Box<[(u32, u8); 1024]>,
}

impl Default for UnicodeWidthCache {
    fn default() -> Self {
        Self {
            entries: Box::new([(u32::MAX, 0); 1024]),
        }
    }
}

impl UnicodeWidthCache {
    #[inline(always)]
    fn width(&mut self, ch: char) -> Option<usize> {
        let cp = ch as u32;
        // Proven fast paths verified exhaustively against `unicode_width::UnicodeWidthChar::width`:
        // - Latin-1 / Latin Extended (`U+00A1..=U+02FF` except `U+00AD`), Cyrillic (`U+0400..=U+0482`,
        //   `U+048A..=U+04FF`), and common punctuation (`U+2010..=U+2027`): always width 1.
        // - Hiragana (`U+3041..=U+3096`), Katakana (`U+30A1..=U+30FA`), CJK Unified Ideographs
        //   (`U+4E00..=U+9FFF`), and Hangul Syllables (`U+AC00..=U+D7A3`): always width 2.
        if cp < 0x0500 {
            if ((0x00A1..=0x02FF).contains(&cp) && cp != 0x00AD)
                || (0x0400..=0x0482).contains(&cp)
                || (0x048A..=0x04FF).contains(&cp)
            {
                return Some(1);
            }
        } else if (0x4E00..=0x9FFF).contains(&cp)
            || (0xAC00..=0xD7A3).contains(&cp)
            || (0x3041..=0x3096).contains(&cp)
            || (0x30A1..=0x30FA).contains(&cp)
        {
            return Some(2);
        } else if (0x2010..=0x2027).contains(&cp) {
            return Some(1);
        }
        // Knuth golden-ratio multiplicative hash into 1024 slots (<2% collision rate on multilingual text).
        let idx = ((cp.wrapping_mul(0x9E37_79B1)) >> 22) as usize;
        let entry = &mut self.entries[idx];
        let w = if entry.0 == cp {
            entry.1
        } else {
            let computed = UnicodeWidthChar::width(ch).map_or(255u8, |v| v as u8);
            *entry = (cp, computed);
            computed
        };
        if w == 255 { None } else { Some(w as usize) }
    }
}

/// Find the end of a single complete 7-bit escape sequence starting at `bytes[0] == 0x1b`.
///
/// Returns `Some((seq_len, is_vte_noop))` if a complete sequence ends within `bytes` and leaves
/// `vte::ansi::Processor` cleanly in `Ground` state, or `None` if the sequence is truncated at
/// the end of `bytes` or contains unexpected control aborts. `is_vte_noop` is `true` for complete
/// `APC`/`SOS`/`PM` strings and complete non-`DECRQSS` `DCS` strings, which `alacritty_terminal`
/// ignores completely.
pub(crate) fn find_single_7bit_sequence_end(bytes: &[u8]) -> Option<(usize, bool)> {
    let len = bytes.len();
    if len < 2 || bytes[0] != 0x1b {
        return None;
    }
    match bytes[1] {
        // CSI (`ESC [ <0x20..=0x3f>* <0x40..=0x7e>`)
        b'[' => {
            let mut p = 2usize;
            while p < len {
                let b = bytes[p];
                if (0x40..=0x7e).contains(&b) {
                    return Some((p + 1, false));
                }
                if (0x20..=0x3f).contains(&b) {
                    p += 1;
                } else {
                    return None;
                }
            }
            None
        }
        // OSC (`ESC ] ... (BEL | ESC \)`)
        b']' => {
            let rem = &bytes[2..];
            let stop = memchr::memchr3(0x07, 0x1b, 0x18, rem)?;
            if memchr::memchr(0x1a, &rem[..stop]).is_some() {
                return None;
            }
            let pos = 2 + stop;
            match bytes[pos] {
                0x07 | 0x18 => Some((pos + 1, false)),
                0x1b if pos + 1 < len && bytes[pos + 1] == b'\\' => Some((pos + 2, false)),
                _ => None,
            }
        }
        // APC / PM / SOS (`ESC _` / `ESC ^` / `ESC X` ... `ESC \`) — ignored by `alacritty_terminal`
        b'_' | b'^' | b'X' => {
            let rem = &bytes[2..];
            let stop = memchr::memchr3(0x1b, 0x18, 0x1a, rem)?;
            let pos = 2 + stop;
            match bytes[pos] {
                0x18 | 0x1a => Some((pos + 1, true)),
                0x1b if pos + 1 < len && bytes[pos + 1] == b'\\' => Some((pos + 2, true)),
                _ => None,
            }
        }
        // DCS (`ESC P ... ESC \`) — ignored by `alacritty_terminal` (inline `DECRQSS` `$q` is handled separately)
        b'P' => {
            let rem = &bytes[2..];
            let stop = memchr::memchr3(0x1b, 0x18, 0x1a, rem)?;
            let pos = 2 + stop;
            let is_decrqss = rem.starts_with(b"$q");
            match bytes[pos] {
                0x18 | 0x1a => Some((pos + 1, !is_decrqss)),
                0x1b if pos + 1 < len && bytes[pos + 1] == b'\\' => {
                    Some((pos + 2, !is_decrqss))
                }
                _ => None,
            }
        }
        // ESC with intermediate bytes (`ESC <0x20..=0x2f>+ <0x30..=0x7e>`)
        0x20..=0x2f => {
            let mut p = 2usize;
            while p < len && (0x20..=0x2f).contains(&bytes[p]) {
                p += 1;
            }
            if p < len && (0x30..=0x7e).contains(&bytes[p]) {
                Some((p + 1, false))
            } else {
                None
            }
        }
        // Simple 2-byte ESC (`ESC 7`, `ESC 8`, `ESC D`, `ESC M`, `ESC c`, etc.)
        0x30..=0x7e => Some((2, false)),
        _ => None,
    }
}

/// Safe 8-byte SWAR scan returning the prefix length of bytes in printable ASCII (`0x20..=0x7E`).
#[inline(always)]
fn scan_printable_ascii_len(slice: &[u8]) -> usize {
    const HI: u64 = 0x8080_8080_8080_8080;
    const ADD_LOW: u64 = 0x6060_6060_6060_6060;
    const ADD_DEL: u64 = 0x0101_0101_0101_0101;
    let mut n = 0usize;
    for chunk in slice.as_chunks::<8>().0 {
        let w = u64::from_ne_bytes(*chunk);
        if (w & HI) == 0
            && (w.wrapping_add(ADD_LOW) & HI) == HI
            && (w.wrapping_add(ADD_DEL) & HI) == 0
        {
            n += 8;
        } else {
            break;
        }
    }
    while n < slice.len() && slice[n].wrapping_sub(0x20) < 0x5f {
        n += 1;
    }
    n
}

/// Process as much of `bytes` as possible starting from Ground state directly against `term`'s grid.
///
/// Returns the number of bytes consumed (`0..=bytes.len()`). Any unconsumed tail `&bytes[consumed..]`
/// starts cleanly on a sequence/control boundary and must be fed to `vte::ansi::Processor`.
pub(crate) fn advance_ground_bulk<T: EventListener>(
    term: &mut Term<T>,
    grapheme: &mut GraphemeState,
    resize_gen: u64,
    bytes: &[u8],
) -> usize {
    if bytes.is_empty() {
        return 0;
    }

    // Verify all preconditions once per chunk (~3ns).
    if grapheme.is_mode_2027()
        || grapheme.decsca_protected()
        || grapheme.has_protected_cells()
        || grapheme.declrmm()
        || grapheme.has_line_attrs()
    {
        return 0;
    }

    let mode = *term.mode();
    if mode.intersects(
        TermMode::INSERT | TermMode::LINE_FEED_NEW_LINE | TermMode::VI | TermMode::ORIGIN,
    ) || !mode.contains(TermMode::LINE_WRAP)
    {
        return 0;
    }
    if term.selection.is_some() {
        return 0;
    }

    let on_alt = mode.contains(TermMode::ALT_SCREEN);
    let cols = term.columns();
    let screen_lines = term.screen_lines();
    if cols < 2 || screen_lines == 0 {
        return 0;
    }

    let (top_1, bottom_1) = grapheme.effective_scroll_region(screen_lines, resize_gen);
    let scroll_top = (top_1 - 1) as i32;
    let scroll_bottom = bottom_1 as i32;

    let grid = term.grid_mut();
    if grid.cursor.charsets != Charsets::default() || grid.cursor.template.extra.is_some() {
        return 0;
    }

    let mut line = grid.cursor.point.line;
    let mut col = grid.cursor.point.column.0;
    let mut input_needs_wrap = grid.cursor.input_needs_wrap;
    let mut fg = grid.cursor.template.fg;
    let mut bg = grid.cursor.template.bg;
    let mut flags = grid.cursor.template.flags;
    let mut scrolled_top_edge: i32 = 0;
    // True when the current row was just freshly reset by `scroll_up` with `row_fresh_bg`
    // and has never been touched outside `0..col`, so cells at `col..cols` already hold
    // default `fg = Foreground`, `bg = row_fresh_bg`, `flags = empty`, `extra = None`, and no wide chars.
    let mut row_is_fresh = false;
    let mut row_fresh_bg = bg;

    let mut pos = 0usize;
    let len = bytes.len();
    // Lazily validated UTF-8 window across the chunk so multi-line UTF-8 streams validate ONCE
    // per chunk instead of once per line.
    let mut validated_utf8: Option<(&str, usize)> = None;

    while pos < len {
        let b0 = bytes[pos];

        // 1. Printable ASCII run (`0x20..=0x7E`): single-pass slice write into current row.
        if b0.wrapping_sub(0x20) < 0x5f {
            if input_needs_wrap {
                grid[line][Column(col)].flags.insert(Flags::WRAPLINE);
                if line.0 + 1 >= scroll_bottom {
                    grid.cursor.template.fg = fg;
                    grid.cursor.template.bg = bg;
                    grid.cursor.template.flags = flags;
                    grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                    if scroll_top == 0 {
                        scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                    }
                    row_is_fresh = true;
                    row_fresh_bg = bg;
                } else {
                    line.0 += 1;
                    row_is_fresh = false;
                }
                col = 0;
                input_needs_wrap = false;
            }

            let avail = cols - col;
            let limit = (len - pos).min(avail);
            let slice = &bytes[pos..pos + limit];
            let n = scan_printable_ascii_len(slice);

            if row_is_fresh
                && fg == AnsiColor::Named(NamedColor::Foreground)
                && bg == row_fresh_bg
                && flags.is_empty()
            {
                let cells = &mut grid[line][Column(col)..Column(col + n)];
                for (cell, &ch_byte) in cells.iter_mut().zip(&slice[..n]) {
                    cell.c = ch_byte as char;
                }
            } else {
                if !row_is_fresh {
                    clear_wide_edges_for_overwrite(grid, line, col, n, cols);
                }
                let cells = &mut grid[line][Column(col)..Column(col + n)];
                for (cell, &ch_byte) in cells.iter_mut().zip(&slice[..n]) {
                    cell.c = ch_byte as char;
                    cell.fg = fg;
                    cell.bg = bg;
                    cell.flags = flags;
                    if cell.extra.is_some() {
                        cell.extra = None;
                    }
                }
            }

            pos += n;
            if col + n < cols {
                col += n;
            } else {
                col = cols - 1;
                input_needs_wrap = true;
            }

            // Fuse the ubiquitous `\r\n` line ending directly onto the end of an ASCII line so we
            // skip 2 outer loop iterations and keep `row_is_fresh` hot without flipping false->true.
            if pos + 1 < len && bytes[pos] == b'\r' && bytes[pos + 1] == b'\n' {
                col = 0;
                input_needs_wrap = false;
                if line.0 + 1 == scroll_bottom {
                    grid.cursor.template.fg = fg;
                    grid.cursor.template.bg = bg;
                    grid.cursor.template.flags = flags;
                    grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                    if scroll_top == 0 {
                        scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                    }
                    row_is_fresh = true;
                    row_fresh_bg = bg;
                } else if (line.0 as usize) + 1 < screen_lines {
                    line.0 += 1;
                    row_is_fresh = false;
                }
                pos += 2;
            }
            continue;
        }

        // 2. Carriage Return (`\r`).
        if b0 == b'\r' {
            if col > 0 {
                row_is_fresh = false;
            }
            col = 0;
            input_needs_wrap = false;
            pos += 1;
            continue;
        }

        // 3. Linefeed (`\n`).
        if b0 == b'\n' {
            input_needs_wrap = false;
            if line.0 + 1 == scroll_bottom {
                grid.cursor.template.fg = fg;
                grid.cursor.template.bg = bg;
                grid.cursor.template.flags = flags;
                grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                if scroll_top == 0 {
                    scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                }
                row_is_fresh = true;
                row_fresh_bg = bg;
            } else if (line.0 as usize) + 1 < screen_lines {
                line.0 += 1;
                row_is_fresh = false;
            }
            pos += 1;
            continue;
        }

        // 4. Hot 7-bit CSI sequences (`SGR`, `CUP`, `EL`, cursor moves, `DEC 2026` sync markers).
        if b0 == 0x1b {
            let prev_line = line;
            let prev_col = col;
            if let Some(next_pos) = try_consume_hot_csi(
                grid,
                bytes,
                pos,
                cols,
                screen_lines,
                &mut line,
                &mut col,
                &mut input_needs_wrap,
                &mut fg,
                &mut bg,
                &mut flags,
            ) {
                if line != prev_line || col < prev_col {
                    row_is_fresh = false;
                }
                pos = next_pos;
                continue;
            }
            break;
        }

        // 5. Multi-byte UTF-8 text run (`>= 0x80`): chunk-validated, single-pass direct row writer.
        //
        // Decodes straight across `\r\n`-separated UTF-8 lines in a single `Chars` pass without
        // per-line `memchr`, intermediate stack copies, or UTF-8 re-slicing. Slices rows in
        // bounded 64-column spans so `row.occ` stays tight while keeping inner writes branch-light.
        if b0 >= 0x80 {
            let valid_str = match validated_utf8 {
                Some((s, base)) if pos >= base && pos < base + s.len() => &s[pos - base..],
                _ => {
                    let s = match std::str::from_utf8(&bytes[pos..]) {
                        Ok(s) => s,
                        Err(err) => {
                            let valid_up_to = err.valid_up_to();
                            if valid_up_to == 0 {
                                break;
                            }
                            match std::str::from_utf8(&bytes[pos..pos + valid_up_to]) {
                                Ok(s) => s,
                                Err(_) => break,
                            }
                        }
                    };
                    validated_utf8 = Some((s, pos));
                    s
                }
            };

            let total_valid_len = valid_str.len();
            let mut chars = valid_str.chars();
            let mut bail = false;
            let width_cache = grapheme.width_cache_mut();
            let mut pending_ch: Option<char> = None;

            loop {
                let first_ch = match pending_ch.take() {
                    Some(c) => c,
                    None => match chars.next() {
                        Some(c) => c,
                        None => break,
                    },
                };

                // Handle `\r` and `\n` inline so multi-line UTF-8 chunks never bounce out to the outer loop.
                if first_ch == '\r' {
                    if col > 0 {
                        row_is_fresh = false;
                    }
                    col = 0;
                    input_needs_wrap = false;
                    continue;
                }
                if first_ch == '\n' {
                    input_needs_wrap = false;
                    if line.0 + 1 == scroll_bottom {
                        grid.cursor.template.fg = fg;
                        grid.cursor.template.bg = bg;
                        grid.cursor.template.flags = flags;
                        grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                        if scroll_top == 0 {
                            scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                        }
                        row_is_fresh = true;
                        row_fresh_bg = bg;
                    } else if (line.0 as usize) + 1 < screen_lines {
                        line.0 += 1;
                        row_is_fresh = false;
                    }
                    continue;
                }

                // Exit back to outer loop on `ESC` (handled by hot CSI or `vte`) or other C0/DEL.
                if first_ch < ' ' || first_ch == '\x7f' {
                    pending_ch = Some(first_ch);
                    bail = first_ch != '\x1b';
                    break;
                }

                // Handle pending wrap before borrowing the row slice.
                if input_needs_wrap {
                    let first_w = if first_ch.is_ascii() {
                        Some(1)
                    } else {
                        width_cache.width(first_ch)
                    };
                    if first_w.is_none() {
                        pending_ch = Some(first_ch);
                        bail = true;
                        break;
                    }
                    if first_w == Some(0) {
                        let mut target_col = col;
                        if grid[line][Column(target_col)]
                            .flags
                            .contains(Flags::WIDE_CHAR_SPACER)
                        {
                            target_col = target_col.saturating_sub(1);
                        }
                        grid[line][Column(target_col)].push_zerowidth(first_ch);
                        continue;
                    }
                    grid[line][Column(col)].flags.insert(Flags::WRAPLINE);
                    if line.0 + 1 >= scroll_bottom {
                        grid.cursor.template.fg = fg;
                        grid.cursor.template.bg = bg;
                        grid.cursor.template.flags = flags;
                        grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                        if scroll_top == 0 {
                            scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                        }
                        row_is_fresh = true;
                        row_fresh_bg = bg;
                    } else {
                        line.0 += 1;
                        row_is_fresh = false;
                    }
                    col = 0;
                    input_needs_wrap = false;
                }

                let start_col = col;
                let slice_end = (start_col + 64).min(cols);
                let fast_default_attrs = row_is_fresh
                    && fg == AnsiColor::Named(NamedColor::Foreground)
                    && bg == row_fresh_bg
                    && flags.is_empty();

                if fast_default_attrs {
                    // Single-pass direct write into freshly scrolled default-attr row.
                    let mut need_wrap_for_wide = false;
                    let mut wide_ch_to_wrap = '\0';
                    let mut combining_to_attach: Option<char> = None;
                    let mut stop_for_crlf = false;
                    {
                        let row = &mut grid[line][Column(start_col)..Column(slice_end)];
                        let mut off = 0usize;
                        let max_off = slice_end - start_col;
                        let mut cur_ch = Some(first_ch);

                        while let Some(ch) = cur_ch {
                            if ch == '\r' || ch == '\n' {
                                pending_ch = Some(ch);
                                stop_for_crlf = true;
                                break;
                            }
                            if ch < ' ' || ch == '\x7f' {
                                pending_ch = Some(ch);
                                bail = ch != '\x1b';
                                break;
                            }
                            if ch.is_ascii() {
                                if off >= max_off {
                                    pending_ch = Some(ch);
                                    break;
                                }
                                row[off].c = ch;
                                off += 1;
                                if start_col + off >= cols {
                                    input_needs_wrap = true;
                                    break;
                                }
                                cur_ch = chars.next();
                                continue;
                            }
                            let Some(w) = width_cache.width(ch) else {
                                pending_ch = Some(ch);
                                bail = true;
                                break;
                            };
                            if w == 1 {
                                if off >= max_off {
                                    pending_ch = Some(ch);
                                    break;
                                }
                                row[off].c = ch;
                                off += 1;
                                if start_col + off >= cols {
                                    input_needs_wrap = true;
                                    break;
                                }
                            } else if w == 2 {
                                if start_col + off + 1 >= cols {
                                    if off >= max_off {
                                        pending_ch = Some(ch);
                                        break;
                                    }
                                    row[off].c = ' ';
                                    row[off].flags =
                                        Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE;
                                    need_wrap_for_wide = true;
                                    wide_ch_to_wrap = ch;
                                    break;
                                }
                                if off + 2 > max_off {
                                    pending_ch = Some(ch);
                                    break;
                                }
                                row[off].c = ch;
                                row[off].flags = Flags::WIDE_CHAR;
                                row[off + 1].c = ' ';
                                row[off + 1].flags = Flags::WIDE_CHAR_SPACER;
                                off += 2;
                                if start_col + off >= cols {
                                    input_needs_wrap = true;
                                    break;
                                }
                            } else if off > 0 {
                                let mut tc = off - 1;
                                if row[tc].flags.contains(Flags::WIDE_CHAR_SPACER) && tc > 0 {
                                    tc -= 1;
                                }
                                row[tc].push_zerowidth(ch);
                            } else {
                                combining_to_attach = Some(ch);
                                break;
                            }
                            cur_ch = chars.next();
                        }

                        col = if input_needs_wrap {
                            cols - 1
                        } else {
                            start_col + off
                        };
                    }

                    if let Some(comb) = combining_to_attach {
                        let mut target_col = col.saturating_sub(1);
                        if grid[line][Column(target_col)]
                            .flags
                            .contains(Flags::WIDE_CHAR_SPACER)
                        {
                            target_col = target_col.saturating_sub(1);
                        }
                        grid[line][Column(target_col)].push_zerowidth(comb);
                        continue;
                    }

                    if need_wrap_for_wide {
                        if line.0 + 1 >= scroll_bottom {
                            grid.cursor.template.fg = fg;
                            grid.cursor.template.bg = bg;
                            grid.cursor.template.flags = flags;
                            grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                            if scroll_top == 0 {
                                scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                            }
                            row_is_fresh = true;
                            row_fresh_bg = bg;
                        } else {
                            line.0 += 1;
                            row_is_fresh = false;
                        }
                        input_needs_wrap = false;
                        if !row_is_fresh {
                            clear_wide_edges_for_overwrite(grid, line, 0, 2, cols);
                        }
                        let pair = &mut grid[line][Column(0)..Column(2)];
                        pair[0].c = wide_ch_to_wrap;
                        pair[0].fg = fg;
                        pair[0].bg = bg;
                        pair[0].flags = Flags::WIDE_CHAR;
                        if pair[0].extra.is_some() {
                            pair[0].extra = None;
                        }
                        pair[1].c = ' ';
                        pair[1].fg = fg;
                        pair[1].bg = bg;
                        pair[1].flags = Flags::WIDE_CHAR_SPACER;
                        if pair[1].extra.is_some() {
                            pair[1].extra = None;
                        }
                        if cols > 2 {
                            col = 2;
                        } else {
                            col = cols - 1;
                            input_needs_wrap = true;
                        }
                        continue;
                    }

                    if stop_for_crlf {
                        if pending_ch == Some('\r') && chars.as_str().starts_with('\n') {
                            pending_ch = None;
                            let _ = chars.next();
                            col = 0;
                            input_needs_wrap = false;
                            if line.0 + 1 == scroll_bottom {
                                grid.cursor.template.fg = fg;
                                grid.cursor.template.bg = bg;
                                grid.cursor.template.flags = flags;
                                grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                                if scroll_top == 0 {
                                    scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                                }
                                row_is_fresh = true;
                                row_fresh_bg = bg;
                            } else if (line.0 as usize) + 1 < screen_lines {
                                line.0 += 1;
                                row_is_fresh = false;
                            }
                            continue;
                        }
                        continue;
                    }

                    if bail || pending_ch == Some('\x1b') {
                        break;
                    }
                    continue;
                }

                // General path (existing row or non-default attributes): single-pass direct write.
                if !row_is_fresh
                    && col > 0
                    && grid[line][Column(col)]
                        .flags
                        .contains(Flags::WIDE_CHAR_SPACER)
                {
                    grid[line][Column(col - 1)].clear_wide();
                }
                let topmost = grid.topmost_line();
                let mut touched_col01_wide = false;
                let mut need_wrap_for_wide = false;
                let mut wide_ch_to_wrap = '\0';
                let mut right_edge_was_wide = false;
                let mut combining_to_attach: Option<char> = None;

                {
                    let row = &mut grid[line][Column(start_col)..Column(slice_end)];
                    let mut off = 0usize;
                    let max_off = slice_end - start_col;
                    let mut cur_ch = Some(first_ch);

                    while let Some(ch) = cur_ch {
                        if ch == '\r' || ch == '\n' {
                            pending_ch = Some(ch);
                            break;
                        }
                        if ch < ' ' || ch == '\x7f' {
                            pending_ch = Some(ch);
                            bail = ch != '\x1b';
                            break;
                        }
                        let w = if ch.is_ascii() {
                            1usize
                        } else {
                            match width_cache.width(ch) {
                                Some(w) => w,
                                None => {
                                    pending_ch = Some(ch);
                                    bail = true;
                                    break;
                                }
                            }
                        };
                        if w == 0 {
                            if off > 0 {
                                let mut tc = off - 1;
                                if row[tc].flags.contains(Flags::WIDE_CHAR_SPACER) && tc > 0 {
                                    tc -= 1;
                                }
                                row[tc].push_zerowidth(ch);
                                cur_ch = chars.next();
                                continue;
                            }
                            combining_to_attach = Some(ch);
                            break;
                        }
                        if w == 1 {
                            if off >= max_off {
                                pending_ch = Some(ch);
                                break;
                            }
                            let cell = &mut row[off];
                            if !row_is_fresh {
                                let prev_flags = cell.flags;
                                if start_col + off <= 1
                                    && prev_flags.intersects(
                                        Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER,
                                    )
                                {
                                    touched_col01_wide = true;
                                }
                                right_edge_was_wide = prev_flags.contains(Flags::WIDE_CHAR);
                            }
                            cell.c = ch;
                            cell.fg = fg;
                            cell.bg = bg;
                            cell.flags = flags;
                            if cell.extra.is_some() {
                                cell.extra = None;
                            }
                            off += 1;
                            if start_col + off >= cols {
                                input_needs_wrap = true;
                                break;
                            }
                        } else {
                            if start_col + off + 1 >= cols {
                                if off >= max_off {
                                    pending_ch = Some(ch);
                                    break;
                                }
                                let placeholder = &mut row[off];
                                if !row_is_fresh
                                    && start_col + off <= 1
                                    && placeholder.flags.intersects(
                                        Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER,
                                    )
                                {
                                    touched_col01_wide = true;
                                }
                                placeholder.c = ' ';
                                placeholder.fg = fg;
                                placeholder.bg = bg;
                                placeholder.flags =
                                    flags | Flags::LEADING_WIDE_CHAR_SPACER | Flags::WRAPLINE;
                                if placeholder.extra.is_some() {
                                    placeholder.extra = None;
                                }
                                need_wrap_for_wide = true;
                                wide_ch_to_wrap = ch;
                                break;
                            }
                            if off + 2 > max_off {
                                pending_ch = Some(ch);
                                break;
                            }
                            if !row_is_fresh {
                                let f0 = row[off].flags;
                                let f1 = row[off + 1].flags;
                                if start_col + off <= 1
                                    && (f0 | f1).intersects(
                                        Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER,
                                    )
                                {
                                    touched_col01_wide = true;
                                }
                                right_edge_was_wide = f1.contains(Flags::WIDE_CHAR);
                            }
                            row[off].c = ch;
                            row[off].fg = fg;
                            row[off].bg = bg;
                            row[off].flags = flags | Flags::WIDE_CHAR;
                            if row[off].extra.is_some() {
                                row[off].extra = None;
                            }
                            row[off + 1].c = ' ';
                            row[off + 1].fg = fg;
                            row[off + 1].bg = bg;
                            row[off + 1].flags = flags | Flags::WIDE_CHAR_SPACER;
                            if row[off + 1].extra.is_some() {
                                row[off + 1].extra = None;
                            }
                            off += 2;
                            if start_col + off >= cols {
                                input_needs_wrap = true;
                                break;
                            }
                        }
                        cur_ch = chars.next();
                    }

                    col = if input_needs_wrap {
                        cols - 1
                    } else {
                        start_col + off
                    };
                }

                if !row_is_fresh {
                    if right_edge_was_wide && !input_needs_wrap && col < cols {
                        grid[line][Column(col)]
                            .flags
                            .remove(Flags::WIDE_CHAR_SPACER);
                    }
                    if touched_col01_wide && line != topmost {
                        grid[line - 1i32][Column(cols - 1)]
                            .flags
                            .remove(Flags::LEADING_WIDE_CHAR_SPACER);
                    }
                }

                if let Some(comb) = combining_to_attach {
                    let mut target_col = col.saturating_sub(1);
                    if grid[line][Column(target_col)]
                        .flags
                        .contains(Flags::WIDE_CHAR_SPACER)
                    {
                        target_col = target_col.saturating_sub(1);
                    }
                    grid[line][Column(target_col)].push_zerowidth(comb);
                    continue;
                }

                if need_wrap_for_wide {
                    if line.0 + 1 >= scroll_bottom {
                        grid.cursor.template.fg = fg;
                        grid.cursor.template.bg = bg;
                        grid.cursor.template.flags = flags;
                        grid.scroll_up(&(Line(scroll_top)..Line(scroll_bottom)), 1);
                        if scroll_top == 0 {
                            scrolled_top_edge = scrolled_top_edge.saturating_add(1);
                        }
                        row_is_fresh = true;
                        row_fresh_bg = bg;
                    } else {
                        line.0 += 1;
                        row_is_fresh = false;
                    }
                    input_needs_wrap = false;
                    if !row_is_fresh {
                        clear_wide_edges_for_overwrite(grid, line, 0, 2, cols);
                    }
                    let pair = &mut grid[line][Column(0)..Column(2)];
                    pair[0].c = wide_ch_to_wrap;
                    pair[0].fg = fg;
                    pair[0].bg = bg;
                    pair[0].flags = flags | Flags::WIDE_CHAR;
                    if pair[0].extra.is_some() {
                        pair[0].extra = None;
                    }
                    pair[1].c = ' ';
                    pair[1].fg = fg;
                    pair[1].bg = bg;
                    pair[1].flags = flags | Flags::WIDE_CHAR_SPACER;
                    if pair[1].extra.is_some() {
                        pair[1].extra = None;
                    }
                    if cols > 2 {
                        col = 2;
                    } else {
                        col = cols - 1;
                        input_needs_wrap = true;
                    }
                    continue;
                }

                if bail || pending_ch == Some('\x1b') {
                    break;
                }
            }

            let unconsumed_tail = chars.as_str().len() + pending_ch.map_or(0, char::len_utf8);
            pos += total_valid_len - unconsumed_tail;
            if bail {
                break;
            }
            continue;
        }

        // Any other C0 control (`\t`, `\x08`, `\x07`, `\x00`, `0x7f`, etc.): exit to `vte`.
        break;
    }

    if pos > 0 {
        grid.cursor.point.line = line;
        grid.cursor.point.column = Column(col);
        grid.cursor.input_needs_wrap = input_needs_wrap;
        grid.cursor.template.fg = fg;
        grid.cursor.template.bg = bg;
        grid.cursor.template.flags = flags;
        if scrolled_top_edge > 0 {
            grapheme.record_scroll_from_fast_path(scrolled_top_edge, on_alt);
        }
    }

    pos
}

/// Mirror `alacritty_terminal::Term::write_at_cursor`'s wide-char neighbor cleanup for a
/// contiguous overwrite of `grid[line][col..col + count]`.
#[inline(always)]
fn clear_wide_edges_for_overwrite(
    grid: &mut Grid<Cell>,
    line: Line,
    col: usize,
    count: usize,
    cols: usize,
) {
    let first_flags = grid[line][Column(col)].flags;
    let last_col = col + count - 1;
    let last_flags = if count == 1 {
        first_flags
    } else {
        grid[line][Column(last_col)].flags
    };

    if first_flags.contains(Flags::WIDE_CHAR_SPACER) && col > 0 {
        grid[line][Column(col - 1)].clear_wide();
    }
    if last_flags.contains(Flags::WIDE_CHAR) && last_col + 1 < cols {
        grid[line][Column(last_col + 1)]
            .flags
            .remove(Flags::WIDE_CHAR_SPACER);
    }
    if col <= 1 && line != grid.topmost_line() {
        let touched_leading = first_flags.intersects(Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER)
            || (col == 0
                && count >= 2
                && grid[line][Column(1)]
                    .flags
                    .intersects(Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER));
        if touched_leading {
            grid[line - 1i32][Column(cols - 1)]
                .flags
                .remove(Flags::LEADING_WIDE_CHAR_SPACER);
        }
    }
}

/// Try to consume a single hot CSI sequence at `bytes[pos..]` (where `bytes[pos] == 0x1b`).
///
/// Returns `Some(next_pos)` on success, or `None` to fall back cleanly to `vte::ansi::Processor`
/// without mutating any state.
#[allow(clippy::too_many_arguments)]
#[inline]
fn try_consume_hot_csi(
    grid: &mut Grid<Cell>,
    bytes: &[u8],
    pos: usize,
    cols: usize,
    screen_lines: usize,
    line: &mut Line,
    col: &mut usize,
    input_needs_wrap: &mut bool,
    fg: &mut AnsiColor,
    bg: &mut AnsiColor,
    flags: &mut Flags,
) -> Option<usize> {
    let len = bytes.len();
    if pos + 2 >= len || bytes[pos + 1] != b'[' {
        return None;
    }

    let b2 = bytes[pos + 2];

    // Ultra-fast short-circuits for the 4 most frequent CSI sequences (`CSI K`, `CSI H`, `CSI 0 m`, `CSI 1 m`).
    if b2 == b'K' {
        if !*input_needs_wrap {
            let default_fg = AnsiColor::Named(NamedColor::Foreground);
            let bg_val = *bg;
            let row = &mut grid[*line];
            for cell in &mut row[Column(*col)..Column(cols)] {
                cell.c = ' ';
                cell.fg = default_fg;
                cell.bg = bg_val;
                cell.flags = Flags::empty();
                if cell.extra.is_some() {
                    cell.extra = None;
                }
            }
        }
        return Some(pos + 3);
    }
    if b2 == b'H' {
        *line = Line(0);
        *col = 0;
        *input_needs_wrap = false;
        return Some(pos + 3);
    }
    if b2 == b'm' {
        *fg = AnsiColor::Named(NamedColor::Foreground);
        *bg = AnsiColor::Named(NamedColor::Background);
        *flags = Flags::empty();
        return Some(pos + 3);
    }
    if pos + 3 < len && bytes[pos + 3] == b'm' {
        if b2 == b'0' {
            *fg = AnsiColor::Named(NamedColor::Foreground);
            *bg = AnsiColor::Named(NamedColor::Background);
            *flags = Flags::empty();
            return Some(pos + 4);
        }
        if b2 == b'1' {
            flags.insert(Flags::BOLD);
            return Some(pos + 4);
        }
    }

    // Fast-skip DEC 2026 synchronized update markers (`CSI ? 2026 h` / `CSI ? 2026 l`), which
    // `ProtocolInterceptor` already processed and `alacritty_terminal` ignores as an unknown mode.
    if b2 == b'?' {
        if pos + 8 <= len
            && &bytes[pos + 2..pos + 7] == b"?2026"
            && matches!(bytes[pos + 7], b'h' | b'l')
        {
            return Some(pos + 8);
        }
        return None;
    }

    // Parse strictly numeric/semicolon CSI parameters (reject `?`, `>`, `:`, `$`, `"`, `'`, etc.).
    let mut p = pos + 2;
    let mut params = [0u16; 8];
    let mut param_count = 0usize;
    let mut cur: u16 = 0;
    let mut has_digits = false;
    let mut overflowed_params = false;

    while p < len {
        let b = bytes[p];
        if b.is_ascii_digit() {
            cur = cur.saturating_mul(10).saturating_add(u16::from(b - b'0'));
            has_digits = true;
            p += 1;
        } else if b == b';' {
            if param_count < params.len() {
                params[param_count] = cur;
                param_count += 1;
            } else {
                overflowed_params = true;
            }
            cur = 0;
            has_digits = true;
            p += 1;
        } else {
            break;
        }
    }

    if p >= len {
        return None;
    }
    let final_byte = bytes[p];
    if overflowed_params {
        // Streaming SGR handler for long `CSI ... m` sequences (>8 params, e.g. 1024-param SGR).
        if final_byte == b'm' {
            return apply_long_sgr_slice(&bytes[pos + 2..p], fg, bg, flags).then_some(p + 1);
        }
        return None;
    }
    if has_digits {
        if param_count >= params.len() {
            if final_byte == b'm' {
                return apply_long_sgr_slice(&bytes[pos + 2..p], fg, bg, flags).then_some(p + 1);
            }
            return None;
        }
        params[param_count] = cur;
        param_count += 1;
    }
    let next_pos = p + 1;

    match final_byte {
        // SGR (`CSI ... m`)
        b'm' => {
            if param_count == 0 {
                *fg = AnsiColor::Named(NamedColor::Foreground);
                *bg = AnsiColor::Named(NamedColor::Background);
                *flags = Flags::empty();
                return Some(next_pos);
            }
            let mut next_fg = *fg;
            let mut next_bg = *bg;
            let mut next_flags = *flags;
            let mut i = 0usize;
            while i < param_count {
                match params[i] {
                    0 => {
                        next_fg = AnsiColor::Named(NamedColor::Foreground);
                        next_bg = AnsiColor::Named(NamedColor::Background);
                        next_flags = Flags::empty();
                    }
                    1 => next_flags.insert(Flags::BOLD),
                    2 => next_flags.insert(Flags::DIM),
                    3 => next_flags.insert(Flags::ITALIC),
                    4 => {
                        next_flags.remove(Flags::ALL_UNDERLINES);
                        next_flags.insert(Flags::UNDERLINE);
                    }
                    7 => next_flags.insert(Flags::INVERSE),
                    8 => next_flags.insert(Flags::HIDDEN),
                    9 => next_flags.insert(Flags::STRIKEOUT),
                    21 => {
                        next_flags.remove(Flags::ALL_UNDERLINES);
                        next_flags.insert(Flags::DOUBLE_UNDERLINE);
                    }
                    22 => next_flags.remove(Flags::BOLD | Flags::DIM),
                    23 => next_flags.remove(Flags::ITALIC),
                    24 => next_flags.remove(Flags::ALL_UNDERLINES),
                    27 => next_flags.remove(Flags::INVERSE),
                    28 => next_flags.remove(Flags::HIDDEN),
                    29 => next_flags.remove(Flags::STRIKEOUT),
                    30 => next_fg = AnsiColor::Named(NamedColor::Black),
                    31 => next_fg = AnsiColor::Named(NamedColor::Red),
                    32 => next_fg = AnsiColor::Named(NamedColor::Green),
                    33 => next_fg = AnsiColor::Named(NamedColor::Yellow),
                    34 => next_fg = AnsiColor::Named(NamedColor::Blue),
                    35 => next_fg = AnsiColor::Named(NamedColor::Magenta),
                    36 => next_fg = AnsiColor::Named(NamedColor::Cyan),
                    37 => next_fg = AnsiColor::Named(NamedColor::White),
                    39 => next_fg = AnsiColor::Named(NamedColor::Foreground),
                    40 => next_bg = AnsiColor::Named(NamedColor::Black),
                    41 => next_bg = AnsiColor::Named(NamedColor::Red),
                    42 => next_bg = AnsiColor::Named(NamedColor::Green),
                    43 => next_bg = AnsiColor::Named(NamedColor::Yellow),
                    44 => next_bg = AnsiColor::Named(NamedColor::Blue),
                    45 => next_bg = AnsiColor::Named(NamedColor::Magenta),
                    46 => next_bg = AnsiColor::Named(NamedColor::Cyan),
                    47 => next_bg = AnsiColor::Named(NamedColor::White),
                    49 => next_bg = AnsiColor::Named(NamedColor::Background),
                    90 => next_fg = AnsiColor::Named(NamedColor::BrightBlack),
                    91 => next_fg = AnsiColor::Named(NamedColor::BrightRed),
                    92 => next_fg = AnsiColor::Named(NamedColor::BrightGreen),
                    93 => next_fg = AnsiColor::Named(NamedColor::BrightYellow),
                    94 => next_fg = AnsiColor::Named(NamedColor::BrightBlue),
                    95 => next_fg = AnsiColor::Named(NamedColor::BrightMagenta),
                    96 => next_fg = AnsiColor::Named(NamedColor::BrightCyan),
                    97 => next_fg = AnsiColor::Named(NamedColor::BrightWhite),
                    100 => next_bg = AnsiColor::Named(NamedColor::BrightBlack),
                    101 => next_bg = AnsiColor::Named(NamedColor::BrightRed),
                    102 => next_bg = AnsiColor::Named(NamedColor::BrightGreen),
                    103 => next_bg = AnsiColor::Named(NamedColor::BrightYellow),
                    104 => next_bg = AnsiColor::Named(NamedColor::BrightBlue),
                    105 => next_bg = AnsiColor::Named(NamedColor::BrightMagenta),
                    106 => next_bg = AnsiColor::Named(NamedColor::BrightCyan),
                    107 => next_bg = AnsiColor::Named(NamedColor::BrightWhite),
                    code @ (38 | 48) => {
                        if i + 2 < param_count && params[i + 1] == 5 && params[i + 2] <= 255 {
                            let color = AnsiColor::Indexed(params[i + 2] as u8);
                            if code == 38 {
                                next_fg = color;
                            } else {
                                next_bg = color;
                            }
                            i += 2;
                        } else if i + 4 < param_count
                            && params[i + 1] == 2
                            && params[i + 2] <= 255
                            && params[i + 3] <= 255
                            && params[i + 4] <= 255
                        {
                            let color = AnsiColor::Spec(Rgb {
                                r: params[i + 2] as u8,
                                g: params[i + 3] as u8,
                                b: params[i + 4] as u8,
                            });
                            if code == 38 {
                                next_fg = color;
                            } else {
                                next_bg = color;
                            }
                            i += 4;
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                }
                i += 1;
            }
            *fg = next_fg;
            *bg = next_bg;
            *flags = next_flags;
            Some(next_pos)
        }
        // CUP / HVP (`CSI r ; c H` / `CSI r ; c f`)
        b'H' | b'f' if param_count <= 2 => {
            let r = params[0].max(1) as usize;
            let c = if param_count >= 2 {
                params[1].max(1) as usize
            } else {
                1
            };
            *line = Line((r - 1).min(screen_lines - 1) as i32);
            *col = (c - 1).min(cols - 1);
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // EL (`CSI K` / `CSI 0/1/2 K`)
        b'K' if param_count <= 1 => {
            let mode = if param_count == 0 { 0 } else { params[0] };
            let (left, right) = match mode {
                0 if *input_needs_wrap => return Some(next_pos),
                0 => (*col, cols),
                1 => (0, *col + 1),
                2 => (0, cols),
                _ => return None,
            };
            let default_fg = AnsiColor::Named(NamedColor::Foreground);
            let bg_val = *bg;
            let row = &mut grid[*line];
            for cell in &mut row[Column(left)..Column(right)] {
                cell.c = ' ';
                cell.fg = default_fg;
                cell.bg = bg_val;
                cell.flags = Flags::empty();
                if cell.extra.is_some() {
                    cell.extra = None;
                }
            }
            Some(next_pos)
        }
        // CUU (`CSI n A`)
        b'A' if param_count <= 1 => {
            let n = params[0].max(1) as i32;
            *line = Line((line.0 - n).max(0));
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // CUD (`CSI n B`)
        b'B' if param_count <= 1 => {
            let n = params[0].max(1) as i32;
            *line = Line((line.0 + n).min(screen_lines as i32 - 1));
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // CUF (`CSI n C`)
        b'C' if param_count <= 1 => {
            let n = params[0].max(1) as usize;
            *col = (*col + n).min(cols - 1);
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // CUB (`CSI n D`)
        b'D' if param_count <= 1 => {
            let n = params[0].max(1) as usize;
            *col = col.saturating_sub(n);
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // CHA (`CSI n G`)
        b'G' if param_count <= 1 => {
            let n = params[0].max(1) as usize;
            *col = (n - 1).min(cols - 1);
            *input_needs_wrap = false;
            Some(next_pos)
        }
        // VPA (`CSI n d`)
        b'd' if param_count <= 1 => {
            let n = params[0].max(1) as usize;
            *line = Line((n - 1).min(screen_lines - 1) as i32);
            *input_needs_wrap = false;
            Some(next_pos)
        }
        _ => None,
    }
}

/// Streaming SGR parser for long `CSI ... m` parameter lists (>8 semicolon-separated params).
/// Returns `false` (leaving `fg`/`bg`/`flags` untouched) if any unsupported SGR code is encountered.
fn apply_long_sgr_slice(
    raw: &[u8],
    fg: &mut AnsiColor,
    bg: &mut AnsiColor,
    flags: &mut Flags,
) -> bool {
    let mut next_fg = *fg;
    let mut next_bg = *bg;
    let mut next_flags = *flags;

    let mut iter = raw.split(|&b| b == b';');
    let parse_u16 = |seg: &[u8]| -> u16 {
        let mut v = 0u16;
        for &b in seg {
            v = v.saturating_mul(10).saturating_add(u16::from(b - b'0'));
        }
        v
    };

    while let Some(seg) = iter.next() {
        match parse_u16(seg) {
            0 => {
                next_fg = AnsiColor::Named(NamedColor::Foreground);
                next_bg = AnsiColor::Named(NamedColor::Background);
                next_flags = Flags::empty();
            }
            1 => next_flags.insert(Flags::BOLD),
            2 => next_flags.insert(Flags::DIM),
            3 => next_flags.insert(Flags::ITALIC),
            4 => {
                next_flags.remove(Flags::ALL_UNDERLINES);
                next_flags.insert(Flags::UNDERLINE);
            }
            7 => next_flags.insert(Flags::INVERSE),
            8 => next_flags.insert(Flags::HIDDEN),
            9 => next_flags.insert(Flags::STRIKEOUT),
            21 => {
                next_flags.remove(Flags::ALL_UNDERLINES);
                next_flags.insert(Flags::DOUBLE_UNDERLINE);
            }
            22 => next_flags.remove(Flags::BOLD | Flags::DIM),
            23 => next_flags.remove(Flags::ITALIC),
            24 => next_flags.remove(Flags::ALL_UNDERLINES),
            27 => next_flags.remove(Flags::INVERSE),
            28 => next_flags.remove(Flags::HIDDEN),
            29 => next_flags.remove(Flags::STRIKEOUT),
            30 => next_fg = AnsiColor::Named(NamedColor::Black),
            31 => next_fg = AnsiColor::Named(NamedColor::Red),
            32 => next_fg = AnsiColor::Named(NamedColor::Green),
            33 => next_fg = AnsiColor::Named(NamedColor::Yellow),
            34 => next_fg = AnsiColor::Named(NamedColor::Blue),
            35 => next_fg = AnsiColor::Named(NamedColor::Magenta),
            36 => next_fg = AnsiColor::Named(NamedColor::Cyan),
            37 => next_fg = AnsiColor::Named(NamedColor::White),
            39 => next_fg = AnsiColor::Named(NamedColor::Foreground),
            40 => next_bg = AnsiColor::Named(NamedColor::Black),
            41 => next_bg = AnsiColor::Named(NamedColor::Red),
            42 => next_bg = AnsiColor::Named(NamedColor::Green),
            43 => next_bg = AnsiColor::Named(NamedColor::Yellow),
            44 => next_bg = AnsiColor::Named(NamedColor::Blue),
            45 => next_bg = AnsiColor::Named(NamedColor::Magenta),
            46 => next_bg = AnsiColor::Named(NamedColor::Cyan),
            47 => next_bg = AnsiColor::Named(NamedColor::White),
            49 => next_bg = AnsiColor::Named(NamedColor::Background),
            90 => next_fg = AnsiColor::Named(NamedColor::BrightBlack),
            91 => next_fg = AnsiColor::Named(NamedColor::BrightRed),
            92 => next_fg = AnsiColor::Named(NamedColor::BrightGreen),
            93 => next_fg = AnsiColor::Named(NamedColor::BrightYellow),
            94 => next_fg = AnsiColor::Named(NamedColor::BrightBlue),
            95 => next_fg = AnsiColor::Named(NamedColor::BrightMagenta),
            96 => next_fg = AnsiColor::Named(NamedColor::BrightCyan),
            97 => next_fg = AnsiColor::Named(NamedColor::BrightWhite),
            100 => next_bg = AnsiColor::Named(NamedColor::BrightBlack),
            101 => next_bg = AnsiColor::Named(NamedColor::BrightRed),
            102 => next_bg = AnsiColor::Named(NamedColor::BrightGreen),
            103 => next_bg = AnsiColor::Named(NamedColor::BrightYellow),
            104 => next_bg = AnsiColor::Named(NamedColor::BrightBlue),
            105 => next_bg = AnsiColor::Named(NamedColor::BrightMagenta),
            106 => next_bg = AnsiColor::Named(NamedColor::BrightCyan),
            107 => next_bg = AnsiColor::Named(NamedColor::BrightWhite),
            code @ (38 | 48) => match iter.next().map(parse_u16) {
                Some(5) => {
                    let Some(n) = iter.next().map(parse_u16).filter(|&v| v <= 255) else {
                        return false;
                    };
                    let color = AnsiColor::Indexed(n as u8);
                    if code == 38 {
                        next_fg = color;
                    } else {
                        next_bg = color;
                    }
                }
                Some(2) => {
                    let (Some(r), Some(g), Some(b)) = (
                        iter.next().map(parse_u16).filter(|&v| v <= 255),
                        iter.next().map(parse_u16).filter(|&v| v <= 255),
                        iter.next().map(parse_u16).filter(|&v| v <= 255),
                    ) else {
                        return false;
                    };
                    let color = AnsiColor::Spec(Rgb {
                        r: r as u8,
                        g: g as u8,
                        b: b as u8,
                    });
                    if code == 38 {
                        next_fg = color;
                    } else {
                        next_bg = color;
                    }
                }
                _ => return false,
            },
            _ => return false,
        }
    }

    *fg = next_fg;
    *bg = next_bg;
    *flags = next_flags;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alacritty_terminal::event::VoidListener;
    use alacritty_terminal::term::Config as TermConfig;
    use alacritty_terminal::vte::ansi;

    #[derive(Clone, Copy)]
    struct Dims(usize, usize);
    impl Dimensions for Dims {
        fn total_lines(&self) -> usize {
            self.1
        }
        fn screen_lines(&self) -> usize {
            self.1
        }
        fn columns(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn unicode_width_cache_matches_unicode_width_across_all_bmp_and_sample_smp() {
        let mut cache = UnicodeWidthCache::default();
        for cp in 0x0020u32..=0xFFFF {
            if let Some(ch) = char::from_u32(cp) {
                assert_eq!(
                    cache.width(ch),
                    UnicodeWidthChar::width(ch),
                    "width mismatch for U+{cp:04X}"
                );
            }
        }
        for cp in 0x1F300u32..=0x1FAFF {
            if let Some(ch) = char::from_u32(cp) {
                assert_eq!(
                    cache.width(ch),
                    UnicodeWidthChar::width(ch),
                    "width mismatch for U+{cp:04X}"
                );
            }
        }
    }

    #[test]
    fn ground_bulk_fast_path_matches_vte_bit_for_bit() {
        let payloads: &[&[u8]] = &[
            b"Hello, world! 0123456789\r\nSecond line wrapping past column twenty to test wrapline!\r\n",
            "ÅÄÖ Привет 世界 日本語 한국어 café naïve résumé e\u{0301} — 🚀✨\r\n".as_bytes(),
            b"\x1b[1;1H\x1b[38;2;10;20;30m\x1b[48;5;200m\x1b[1;3;4mStyled\x1b[0m \x1b[K\x1b[3;5H\x1b[2B\x1b[1A\x1b[3C\x1b[1D\x1b[2GX",
            // Wide-char overwrite at col 0, col 1 (spacer), and last-column leading spacer wrap.
            "0123456789012345678界\r\n界A\x1b[2;2H!\x1b[2;1H?\r\n".as_bytes(),
        ];

        let combined: Vec<u8> = payloads.iter().flat_map(|p| p.iter().copied()).collect();
        let dims = Dims(20, 8);
        let mut ref_term = Term::new(TermConfig::default(), &dims, VoidListener);
        let mut ref_parser: ansi::Processor = ansi::Processor::new();
        ref_parser.advance(&mut ref_term, &combined);

        for &chunk_size in &[usize::MAX, 7, 1] {
            let (fast_term, handle) = crate::Terminal::spawn_headless(
                fjord_ssh::SessionSize::new(20, 8),
                false,
                |_| {},
            );
            for slice in combined.chunks(chunk_size) {
                handle.feed(slice);
            }

            let locked = fast_term.term.lock();
            assert_eq!(
                locked.grid().cursor.point,
                ref_term.grid().cursor.point,
                "cursor point mismatch (chunk_size={chunk_size})"
            );
            assert_eq!(
                locked.grid().cursor.input_needs_wrap,
                ref_term.grid().cursor.input_needs_wrap,
                "input_needs_wrap mismatch (chunk_size={chunk_size})"
            );
            assert_eq!(
                locked.grid().cursor.template,
                ref_term.grid().cursor.template,
                "cursor template mismatch (chunk_size={chunk_size})"
            );
            for r in 0..8i32 {
                for c in 0..20usize {
                    assert_eq!(
                        locked.grid()[Line(r)][Column(c)],
                        ref_term.grid()[Line(r)][Column(c)],
                        "cell mismatch at ({r}, {c}) (chunk_size={chunk_size})"
                    );
                }
            }
            drop(locked);
            fast_term.close();
        }
    }
}
