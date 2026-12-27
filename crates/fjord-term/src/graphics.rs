//! Memory-bounded, security-hardened inline terminal graphics engine (`APC G` protocol).
//!
//! Supports direct (`t=d`) inline image transmission in PNG (`f=100`), RGBA (`f=32`), and
//! RGB (`f=24`) formats, optional zlib compression (`o=z`), chunked Base64 streaming (`m=1/0`),
//! capability queries (`a=q`), placement (`a=p`, `a=T`), and deletion (`a=d`).
//!
//! Security guarantees:
//! - Non-direct transmission mediums (`t=f`, `t=t`, `t=s`) are strictly refused so untrusted
//!   remote SSH servers can never instruct the terminal to read local files or shared memory.
//! - Image dimensions, decoded byte size, zlib decompression output, and total per-terminal
//!   image cache memory are all strictly capped with LRU eviction.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::read::ZlibDecoder;

/// Maximum width or height of a single decoded inline image in pixels.
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Maximum decoded BGRA size for a single image (16 MiB).
pub const MAX_SINGLE_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total decoded image RAM retained per terminal (64 MiB).
pub const MAX_TOTAL_GRAPHICS_BYTES: usize = 64 * 1024 * 1024;
/// Maximum accumulated Base64 payload bytes for a chunked transfer.
const MAX_PENDING_BASE64_BYTES: usize = 24 * 1024 * 1024;
/// Maximum simultaneous image placements tracked per terminal.
const MAX_PLACEMENTS: usize = 256;

/// Decoded inline terminal image pre-converted to BGRA8 pixel order for zero-copy GPU upload.
#[derive(Debug, Clone)]
pub struct TerminalImage {
    pub id: u32,
    pub width: u32,
    pub height: u32,
    pub bgra: Arc<Vec<u8>>,
}

/// Viewport-relative inline image placement included in `RenderSnapshot`.
#[derive(Debug, Clone)]
pub struct RenderImagePlacement {
    pub image: Arc<TerminalImage>,
    /// Viewport row index (can be negative if the top of the image scrolled partially off-screen).
    pub row: i32,
    /// Viewport start column.
    pub col: usize,
    /// Placement width in terminal columns.
    pub cols: usize,
    /// Placement height in terminal rows.
    pub rows: usize,
    /// Stacking order (`< 0` renders behind text glyphs, `>= 0` renders above text glyphs).
    pub z_index: i32,
}

#[derive(Debug, Clone)]
struct StoredPlacement {
    image_id: u32,
    placement_id: u32,
    /// Grid line index (`0` = top of active viewport, negative = scrollback history).
    line: i32,
    col: usize,
    cols: usize,
    rows: usize,
    z_index: i32,
    /// Whether this placement belongs to the alternate screen buffer (so primary-screen images
    /// never leak over `vim`/`htop`/`less`, and vice versa).
    on_alt_screen: bool,
}

#[derive(Debug, Clone, Default)]
struct GraphicsParams {
    action: char,
    format: u32,
    medium: char,
    compression: char,
    image_id: u32,
    placement_id: u32,
    src_width: u32,
    src_height: u32,
    cell_x: u32,
    cell_y: u32,
    cols: u32,
    rows: u32,
    z_index: i32,
    more_chunks: bool,
    quiet: u8,
    delete_spec: char,
    do_not_move_cursor: bool,
}

impl GraphicsParams {
    fn parse(control: &str) -> Self {
        let mut p = Self {
            action: 't',
            format: 32,
            medium: 'd',
            compression: '\0',
            delete_spec: 'a',
            ..Default::default()
        };
        if control.is_empty() {
            return p;
        }
        for pair in control.split(',') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "a" => {
                    if let Some(c) = v.chars().next() {
                        p.action = c;
                    }
                }
                "f" => p.format = v.parse().unwrap_or(32),
                "t" => {
                    if let Some(c) = v.chars().next() {
                        p.medium = c;
                    }
                }
                "o" => {
                    if let Some(c) = v.chars().next() {
                        p.compression = c;
                    }
                }
                "i" => p.image_id = v.parse().unwrap_or(0),
                "p" => p.placement_id = v.parse().unwrap_or(0),
                "s" => p.src_width = v.parse().unwrap_or(0),
                "v" => p.src_height = v.parse().unwrap_or(0),
                "x" => p.cell_x = v.parse().unwrap_or(0),
                "y" => p.cell_y = v.parse().unwrap_or(0),
                "c" => p.cols = v.parse().unwrap_or(0),
                "r" => p.rows = v.parse().unwrap_or(0),
                "z" => p.z_index = v.parse().unwrap_or(0),
                "m" => p.more_chunks = v == "1",
                "q" => p.quiet = v.parse().unwrap_or(0),
                "d" => {
                    if let Some(c) = v.chars().next() {
                        p.delete_spec = c;
                    }
                }
                "C" => p.do_not_move_cursor = v == "1",
                _ => {}
            }
        }
        p
    }
}

struct PendingChunk {
    params: GraphicsParams,
    /// Streaming decoded bytes (used when chunks arrive as clean 4-byte-aligned base64).
    decoded: Vec<u8>,
    /// True when `decoded` has already been swizzled from RGBA to BGRA inline in L1 cache.
    already_bgra: bool,
    /// Fallback raw base64 buffer used only if a chunk contains whitespace or misaligned padding.
    fallback_b64: Option<Vec<u8>>,
    /// Total base64 bytes accepted across chunks (for `MAX_PENDING_BASE64_BYTES` DoS cap).
    total_b64_bytes: usize,
}

#[inline]
fn swizzle_rgba_to_bgra_in_place(buf: &mut [u8]) {
    for px in buf.as_chunks_mut::<4>().0 {
        let v = u32::from_ne_bytes(*px);
        *px = ((v & 0xFF00_FF00) | ((v & 0x00FF_0000) >> 16) | ((v & 0x0000_00FF) << 16))
            .to_ne_bytes();
    }
}

/// Try to base64-decode one clean, 4-byte-aligned chunk directly into `dst`, swizzling RGBA->BGRA
/// in L1 cache if `swizzle_rgba` is set. Returns `false` if the chunk needs whitespace/alignment fallback.
#[inline]
fn try_decode_chunk_streaming(
    payload_b64: &[u8],
    dst: &mut Vec<u8>,
    swizzle_rgba: bool,
) -> bool {
    if payload_b64.is_empty() {
        return true;
    }
    if !payload_b64.len().is_multiple_of(4) || payload_b64.ends_with(b"=") {
        return false;
    }
    let start = dst.len();
    if BASE64.decode_vec(payload_b64, dst).is_err() {
        dst.truncate(start);
        return false;
    }
    if swizzle_rgba {
        if !(dst.len() - start).is_multiple_of(4) {
            dst.truncate(start);
            return false;
        }
        swizzle_rgba_to_bgra_in_place(&mut dst[start..]);
    }
    true
}

/// Outcome of processing one `APC G`, `OSC 1337`, or DEC Sixel graphics command.
pub(crate) struct GraphicsCommandOutcome {
    /// Optional protocol reply (`ESC _ G ... ESC \`) to write back to the PTY.
    pub reply: Option<Vec<u8>>,
    /// Number of rows to advance the terminal cursor if an image was placed.
    pub cursor_advance_rows: usize,
    /// Placement width in terminal columns (used by DEC mode 8452 Sixel cursor-right positioning).
    pub placed_cols: usize,
    /// True if visible image state changed and the UI should repaint.
    pub dirty: bool,
}

/// Per-terminal bounded store for decoded images and active placements.
pub(crate) struct GraphicsStore {
    images: HashMap<u32, Arc<TerminalImage>>,
    /// Image IDs allocated anonymously (`i=0`, Sixel, or `OSC 1337`), freed automatically
    /// once their last placement leaves history or is deleted.
    anonymous_ids: HashSet<u32>,
    lru_order: VecDeque<u32>,
    total_bytes: usize,
    placements: Vec<StoredPlacement>,
    pending: Option<PendingChunk>,
    reusable_b64_buf: Vec<u8>,
    reusable_decoded_buf: Vec<u8>,
    next_auto_id: u32,
}

impl Default for GraphicsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphicsStore {
    const PER_IMAGE_OVERHEAD_BYTES: usize = 256;
    const MAX_REUSABLE_B64_CAP: usize = 512 * 1024;
    const MAX_REUSABLE_DECODED_CAP: usize = 512 * 1024;

    pub(crate) fn new() -> Self {
        Self {
            images: HashMap::new(),
            anonymous_ids: HashSet::new(),
            lru_order: VecDeque::new(),
            total_bytes: 0,
            placements: Vec::new(),
            pending: None,
            reusable_b64_buf: Vec::new(),
            reusable_decoded_buf: Vec::new(),
            next_auto_id: 1,
        }
    }

    fn alloc_id(&mut self, requested: u32) -> (u32, bool) {
        if requested != 0 {
            return (requested, false);
        }
        loop {
            let id = self.next_auto_id;
            self.next_auto_id = self.next_auto_id.wrapping_add(1).max(1);
            if !self.images.contains_key(&id) {
                return (id, true);
            }
        }
    }

    fn remove_image(&mut self, id: u32) -> bool {
        self.anonymous_ids.remove(&id);
        if let Some(removed) = self.images.remove(&id) {
            self.total_bytes = self.total_bytes.saturating_sub(
                removed
                    .bgra
                    .len()
                    .saturating_add(Self::PER_IMAGE_OVERHEAD_BYTES),
            );
            self.lru_order.retain(|&x| x != id);
            if let Ok(owned) = Arc::try_unwrap(removed)
                && let Ok(mut recycled) = Arc::try_unwrap(owned.bgra)
                && recycled.capacity() <= Self::MAX_REUSABLE_DECODED_CAP
                && recycled.capacity() > self.reusable_decoded_buf.capacity()
            {
                recycled.clear();
                self.reusable_decoded_buf = recycled;
            }
            true
        } else {
            false
        }
    }

    fn prune_orphaned_anonymous_images(&mut self) {
        if self.anonymous_ids.is_empty() {
            return;
        }
        let orphans: Vec<u32> = self
            .anonymous_ids
            .iter()
            .copied()
            .filter(|id| !self.placements.iter().any(|pl| pl.image_id == *id))
            .collect();
        for id in orphans {
            self.remove_image(id);
        }
    }

    /// Shift placements on the active screen (`primary` or `alt`) up when lines scroll off the top,
    /// pruning placements that leave history and freeing any orphaned anonymous images.
    pub(crate) fn on_scroll(&mut self, scrolled_lines: i32, min_history_line: i32, on_alt_screen: bool) {
        if scrolled_lines <= 0 || self.placements.is_empty() {
            return;
        }
        let mut removed_any = false;
        for pl in &mut self.placements {
            if pl.on_alt_screen == on_alt_screen {
                pl.line -= scrolled_lines;
            }
        }
        let before = self.placements.len();
        let cutoff = if on_alt_screen { 0 } else { min_history_line };
        self.placements
            .retain(|pl| pl.on_alt_screen != on_alt_screen || pl.line + (pl.rows as i32) > cutoff);
        if self.placements.len() != before {
            removed_any = true;
        }
        if removed_any {
            self.prune_orphaned_anonymous_images();
        }
    }

    /// Remove primary-screen placements living strictly in erased scrollback history (`ED 3`)
    /// and free unplaced images so clearing scrollback releases image memory cleanly.
    pub(crate) fn clear_scrollback_placements(&mut self) -> bool {
        let before_pl = self.placements.len();
        let before_img = self.images.len();
        self.placements
            .retain(|pl| pl.on_alt_screen || pl.line + (pl.rows as i32) > 0);
        let unplaced: Vec<u32> = self
            .images
            .keys()
            .copied()
            .filter(|id| !self.placements.iter().any(|pl| pl.image_id == *id))
            .collect();
        for id in unplaced {
            self.remove_image(id);
        }
        before_pl != self.placements.len() || before_img != self.images.len()
    }

    /// Clear all primary-screen placements (visible + scrollback) and free images that have no
    /// remaining placements (used by `clear_scrollback_and_screen` / Cmd+K).
    pub(crate) fn clear_primary_screen_and_scrollback(&mut self) -> bool {
        let before_pl = self.placements.len();
        let before_img = self.images.len();
        self.placements.retain(|pl| pl.on_alt_screen);
        let unplaced: Vec<u32> = self
            .images
            .keys()
            .copied()
            .filter(|id| !self.placements.iter().any(|pl| pl.image_id == *id))
            .collect();
        for id in unplaced {
            self.remove_image(id);
        }
        before_pl != self.placements.len() || before_img != self.images.len()
    }

    /// Clear transient placements created inside the alternate screen buffer when leaving it,
    /// freeing any orphaned anonymous images.
    pub(crate) fn clear_alt_screen_placements(&mut self) -> bool {
        let before = self.placements.len();
        self.placements.retain(|pl| !pl.on_alt_screen);
        let changed = self.placements.len() != before;
        if changed {
            self.prune_orphaned_anonymous_images();
        }
        changed
    }

    /// Collect all placements currently intersecting the visible viewport on the active screen buffer.
    pub(crate) fn visible_placements(
        &self,
        display_offset: usize,
        screen_lines: usize,
        in_alt_screen: bool,
        out: &mut Vec<RenderImagePlacement>,
    ) {
        out.clear();
        if self.placements.is_empty() {
            return;
        }
        let offset = if in_alt_screen { 0 } else { display_offset as i32 };
        let rows_i32 = screen_lines as i32;
        for pl in &self.placements {
            if pl.on_alt_screen != in_alt_screen {
                continue;
            }
            let vp_row = pl.line + offset;
            if vp_row >= rows_i32 || vp_row + pl.rows as i32 <= 0 {
                continue;
            }
            if let Some(img) = self.images.get(&pl.image_id) {
                out.push(RenderImagePlacement {
                    image: Arc::clone(img),
                    row: vp_row,
                    col: pl.col,
                    cols: pl.cols,
                    rows: pl.rows,
                    z_index: pl.z_index,
                });
            }
        }
    }

    /// Return all currently stored image IDs (used by GPU renderer to release evicted VRAM textures).
    pub(crate) fn live_image_ids(&self) -> Vec<u32> {
        self.images.keys().copied().collect()
    }

    /// Handle one complete `APC G` payload (bytes after `ESC _ G` and before `ESC \`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_apc_command(
        &mut self,
        raw: &[u8],
        cursor_line: i32,
        cursor_col: usize,
        cell_w: u16,
        cell_h: u16,
        screen_cols: usize,
        on_alt_screen: bool,
    ) -> GraphicsCommandOutcome {
        let (control_bytes, payload_bytes) = match memchr::memchr(b';', raw) {
            Some(idx) => (&raw[..idx], &raw[idx + 1..]),
            None => (raw, &[][..]),
        };

        // Ultra-fast path for chunked continuation frames (`m=1;...`), avoiding UTF-8/param parsing.
        if control_bytes == b"m=1"
            && let Some(pending) = self.pending.as_mut()
        {
            if pending.total_b64_bytes.saturating_add(payload_bytes.len())
                > MAX_PENDING_BASE64_BYTES
            {
                let pending = self.pending.take().unwrap();
                return GraphicsCommandOutcome {
                    reply: format_reply(
                        pending.params.image_id,
                        pending.params.placement_id,
                        pending.params.quiet,
                        Err("EFBIG:image payload exceeds limit"),
                    ),
                    cursor_advance_rows: 0,
                    placed_cols: 0,
                    dirty: false,
                };
            }
            pending.total_b64_bytes += payload_bytes.len();
            if let Some(fb) = pending.fallback_b64.as_mut() {
                fb.extend_from_slice(payload_bytes);
            } else if !try_decode_chunk_streaming(
                payload_bytes,
                &mut pending.decoded,
                pending.already_bgra,
            ) {
                // Rare non-aligned or whitespace-containing continuation: fall back cleanly.
                let mut fb = std::mem::take(&mut self.reusable_b64_buf);
                fb.clear();
                if pending.already_bgra {
                    swizzle_rgba_to_bgra_in_place(&mut pending.decoded);
                    pending.already_bgra = false;
                }
                let re_enc = BASE64.encode(&pending.decoded);
                fb.extend_from_slice(re_enc.as_bytes());
                fb.extend_from_slice(payload_bytes);
                pending.decoded.clear();
                pending.fallback_b64 = Some(fb);
            }
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        }

        let Ok(control_str) = std::str::from_utf8(control_bytes) else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };

        let chunk_params = GraphicsParams::parse(control_str);

        enum AssembledPayload<'a> {
            Base64(std::borrow::Cow<'a, [u8]>),
            Decoded { bytes: Vec<u8>, already_bgra: bool },
        }

        // If a chunked transfer is already in progress, append payload until `m=0`.
        let (params, assembled): (GraphicsParams, AssembledPayload<'_>) =
            if let Some(mut pending) = self.pending.take() {
                if pending.total_b64_bytes.saturating_add(payload_bytes.len())
                    > MAX_PENDING_BASE64_BYTES
                {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            pending.params.image_id,
                            pending.params.placement_id,
                            pending.params.quiet,
                            Err("EFBIG:image payload exceeds limit"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                }
                pending.total_b64_bytes += payload_bytes.len();
                if let Some(fb) = pending.fallback_b64.as_mut() {
                    fb.extend_from_slice(payload_bytes);
                    if chunk_params.more_chunks {
                        self.pending = Some(pending);
                        return GraphicsCommandOutcome {
                            reply: None,
                            cursor_advance_rows: 0,
                            placed_cols: 0,
                            dirty: false,
                        };
                    }
                    let buf = pending.fallback_b64.take().unwrap();
                    (
                        pending.params,
                        AssembledPayload::Base64(std::borrow::Cow::Owned(buf)),
                    )
                } else {
                    let ok = if chunk_params.more_chunks {
                        try_decode_chunk_streaming(
                            payload_bytes,
                            &mut pending.decoded,
                            pending.already_bgra,
                        )
                    } else {
                        // Final chunk (`m=0`): may end with `=` padding or trailing bytes; decode directly into `pending.decoded`.
                        let start = pending.decoded.len();
                        if BASE64.decode_vec(payload_bytes, &mut pending.decoded).is_ok() {
                            if pending.already_bgra {
                                swizzle_rgba_to_bgra_in_place(&mut pending.decoded[start..]);
                            }
                            true
                        } else {
                            pending.decoded.truncate(start);
                            false
                        }
                    };

                    if !ok {
                        // Only re-assemble raw base64 if the chunk actually contained whitespace or
                        // non-4-byte continuation framing; otherwise fail fast without re-encoding.
                        let needs_reassembly = chunk_params.more_chunks
                            || payload_bytes.iter().any(u8::is_ascii_whitespace);
                        if !needs_reassembly {
                            return GraphicsCommandOutcome {
                                reply: format_reply(
                                    pending.params.image_id,
                                    pending.params.placement_id,
                                    pending.params.quiet,
                                    Err("EINVAL:invalid base64 payload"),
                                ),
                                cursor_advance_rows: 0,
                                placed_cols: 0,
                                dirty: false,
                            };
                        }
                        let mut fb = std::mem::take(&mut self.reusable_b64_buf);
                        fb.clear();
                        if pending.already_bgra {
                            swizzle_rgba_to_bgra_in_place(&mut pending.decoded);
                            pending.already_bgra = false;
                        }
                        let re_enc = BASE64.encode(&pending.decoded);
                        fb.extend_from_slice(re_enc.as_bytes());
                        fb.extend_from_slice(payload_bytes);
                        pending.decoded.clear();
                        if chunk_params.more_chunks {
                            pending.fallback_b64 = Some(fb);
                            self.pending = Some(pending);
                            return GraphicsCommandOutcome {
                                reply: None,
                                cursor_advance_rows: 0,
                                placed_cols: 0,
                                dirty: false,
                            };
                        }
                        (
                            pending.params,
                            AssembledPayload::Base64(std::borrow::Cow::Owned(fb)),
                        )
                    } else if chunk_params.more_chunks {
                        self.pending = Some(pending);
                        return GraphicsCommandOutcome {
                            reply: None,
                            cursor_advance_rows: 0,
                            placed_cols: 0,
                            dirty: false,
                        };
                    } else {
                        (
                            pending.params,
                            AssembledPayload::Decoded {
                                bytes: pending.decoded,
                                already_bgra: pending.already_bgra,
                            },
                        )
                    }
                }
            } else if chunk_params.more_chunks {
                if chunk_params.medium != 'd' {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            chunk_params.image_id,
                            chunk_params.placement_id,
                            chunk_params.quiet,
                            Err("ENOTSUP:only direct transmission is supported"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                }
                if payload_bytes.len() > MAX_PENDING_BASE64_BYTES {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            chunk_params.image_id,
                            chunk_params.placement_id,
                            chunk_params.quiet,
                            Err("EFBIG:image payload exceeds limit"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                }
                let swizzle_rgba = chunk_params.format == 32 && chunk_params.compression == '\0';
                let prealloc = if swizzle_rgba {
                    (chunk_params.src_width as usize)
                        .saturating_mul(chunk_params.src_height as usize)
                        .saturating_mul(4)
                        .clamp(16 * 1024, MAX_SINGLE_IMAGE_BYTES)
                } else {
                    payload_bytes.len().max(16 * 1024)
                };
                let mut decoded = std::mem::take(&mut self.reusable_decoded_buf);
                decoded.clear();
                if decoded.capacity() < prealloc {
                    decoded.reserve(prealloc - decoded.capacity());
                }
                if try_decode_chunk_streaming(payload_bytes, &mut decoded, swizzle_rgba) {
                    self.pending = Some(PendingChunk {
                        params: chunk_params,
                        decoded,
                        already_bgra: swizzle_rgba,
                        fallback_b64: None,
                        total_b64_bytes: payload_bytes.len(),
                    });
                } else {
                    let mut fb = std::mem::take(&mut self.reusable_b64_buf);
                    fb.clear();
                    fb.extend_from_slice(payload_bytes);
                    self.pending = Some(PendingChunk {
                        params: chunk_params,
                        decoded: Vec::new(),
                        already_bgra: false,
                        fallback_b64: Some(fb),
                        total_b64_bytes: payload_bytes.len(),
                    });
                }
                return GraphicsCommandOutcome {
                    reply: None,
                    cursor_advance_rows: 0,
                    placed_cols: 0,
                    dirty: false,
                };
            } else {
                (
                    chunk_params,
                    AssembledPayload::Base64(std::borrow::Cow::Borrowed(payload_bytes)),
                )
            };

        let mut recyclable_b64: Option<Vec<u8>> = None;
        let decode_assembled = |params: &GraphicsParams,
                                assembled: AssembledPayload<'_>,
                                recyclable: &mut Option<Vec<u8>>|
         -> Result<(u32, u32, Vec<u8>), String> {
            match assembled {
                AssembledPayload::Base64(cow) => {
                    let res = decode_image_payload(params, &cow);
                    if let std::borrow::Cow::Owned(buf) = cow {
                        *recyclable = Some(buf);
                    }
                    res
                }
                AssembledPayload::Decoded {
                    mut bytes,
                    already_bgra,
                } => {
                    if already_bgra {
                        let expected = validate_dimensions(params.src_width, params.src_height)?;
                        if bytes.len() < expected {
                            return Err("EINVAL:truncated RGBA image payload".to_string());
                        }
                        bytes.truncate(expected);
                        Ok((params.src_width, params.src_height, bytes))
                    } else {
                        decode_decoded_bytes(params, bytes)
                    }
                }
            }
        };

        let outcome = match params.action {
            // Query graphics support without storing or displaying.
            'q' => {
                if params.medium != 'd' {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            params.image_id,
                            params.placement_id,
                            params.quiet,
                            Err("ENOTSUP:only direct transmission is supported"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                }
                let res =
                    decode_assembled(&params, assembled, &mut recyclable_b64).map(|_| ());
                GraphicsCommandOutcome {
                    reply: format_reply(
                        params.image_id,
                        params.placement_id,
                        params.quiet,
                        res.as_ref().map(|_| ()).map_err(String::as_str),
                    ),
                    cursor_advance_rows: 0,
                    placed_cols: 0,
                    dirty: false,
                }
            }
            // Transmit (`t`) or Transmit + Display (`T`).
            't' | 'T' => {
                if params.medium != 'd' {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            params.image_id,
                            params.placement_id,
                            params.quiet,
                            Err("ENOTSUP:only direct transmission is supported"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                }
                let (width, height, bgra) =
                    match decode_assembled(&params, assembled, &mut recyclable_b64) {
                        Ok(decoded) => decoded,
                        Err(err) => {
                            return GraphicsCommandOutcome {
                                reply: format_reply(
                                    params.image_id,
                                    params.placement_id,
                                    params.quiet,
                                    Err(&err),
                                ),
                                cursor_advance_rows: 0,
                                placed_cols: 0,
                                dirty: false,
                            };
                        }
                    };

                let (id, is_anonymous) = self.alloc_id(params.image_id);
                let img = Arc::new(TerminalImage {
                    id,
                    width,
                    height,
                    bgra: Arc::new(bgra),
                });
                self.insert_image(img, is_anonymous);

                let mut advance_rows = 0usize;
                let mut placed_cols = 0usize;
                let mut dirty = false;
                if params.action == 'T' {
                    let (cols, rows) = compute_placement_cells(
                        width,
                        height,
                        params.cols,
                        params.rows,
                        cell_w,
                        cell_h,
                        screen_cols,
                    );
                    placed_cols = cols;
                    self.add_placement(StoredPlacement {
                        image_id: id,
                        placement_id: params.placement_id,
                        line: cursor_line,
                        col: cursor_col,
                        cols,
                        rows,
                        z_index: params.z_index,
                        on_alt_screen,
                    });
                    if !params.do_not_move_cursor {
                        advance_rows = rows;
                    }
                    dirty = true;
                }

                GraphicsCommandOutcome {
                    reply: format_reply(id, params.placement_id, params.quiet, Ok(())),
                    cursor_advance_rows: advance_rows,
                    placed_cols,
                    dirty,
                }
            }
            // Place a previously transmitted image.
            'p' => {
                let Some(img) = self.images.get(&params.image_id).cloned() else {
                    return GraphicsCommandOutcome {
                        reply: format_reply(
                            params.image_id,
                            params.placement_id,
                            params.quiet,
                            Err("ENOENT:image not found"),
                        ),
                        cursor_advance_rows: 0,
                        placed_cols: 0,
                        dirty: false,
                    };
                };
                let (cols, rows) = compute_placement_cells(
                    img.width,
                    img.height,
                    params.cols,
                    params.rows,
                    cell_w,
                    cell_h,
                    screen_cols,
                );
                self.add_placement(StoredPlacement {
                    image_id: img.id,
                    placement_id: params.placement_id,
                    line: cursor_line,
                    col: cursor_col,
                    cols,
                    rows,
                    z_index: params.z_index,
                    on_alt_screen,
                });
                GraphicsCommandOutcome {
                    reply: format_reply(img.id, params.placement_id, params.quiet, Ok(())),
                    cursor_advance_rows: if params.do_not_move_cursor { 0 } else { rows },
                    placed_cols: cols,
                    dirty: true,
                }
            }
            // Delete placements / images.
            'd' => {
                let dirty = self.delete_by_spec(&params, cursor_line, cursor_col, on_alt_screen);
                GraphicsCommandOutcome {
                    reply: None,
                    cursor_advance_rows: 0,
                    placed_cols: 0,
                    dirty,
                }
            }
            _ => GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            },
        };
        if let Some(mut buf) = recyclable_b64
            && buf.capacity() <= Self::MAX_REUSABLE_B64_CAP
        {
            buf.clear();
            self.reusable_b64_buf = buf;
        }
        outcome
    }

    /// Decode and place an `OSC 1337;File=<args>:<base64>` inline image payload.
    ///
    /// Supports `inline=1`, optional `width` / `height` (`N`, `Npx`, `N%`, `auto`), and PNG images
    /// bounded by the same dimension and memory limits as `APC G`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_osc1337_file(
        &mut self,
        payload: &[u8],
        cursor_line: i32,
        cursor_col: usize,
        cell_w: u16,
        cell_h: u16,
        screen_cols: usize,
        screen_rows: usize,
        on_alt_screen: bool,
    ) -> GraphicsCommandOutcome {
        let Some(colon_pos) = payload.iter().position(|&b| b == b':') else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };
        let Ok(header) = std::str::from_utf8(&payload[..colon_pos]) else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };
        let b64_data = &payload[colon_pos + 1..];
        if b64_data.is_empty() || b64_data.len() > MAX_PENDING_BASE64_BYTES {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        }

        let mut inline = false;
        let mut preserve_aspect_ratio = true;
        let mut req_cols = 0u32;
        let mut req_rows = 0u32;

        for pair in header.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k.trim() {
                "inline" => inline = v.trim() == "1",
                "preserveAspectRatio" => preserve_aspect_ratio = v.trim() != "0",
                "width" => {
                    req_cols = parse_osc1337_dimension(v.trim(), cell_w, screen_cols);
                }
                "height" => {
                    req_rows = parse_osc1337_dimension(v.trim(), cell_h, screen_rows.max(1));
                }
                _ => {}
            }
        }
        if !inline {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        }

        let stripped: Vec<u8> = b64_data
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let Ok(raw_bytes) = BASE64.decode(&stripped) else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };
        let Ok((width, height, bgra)) = decode_png_to_bgra(&raw_bytes) else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };

        let (id, is_anonymous) = self.alloc_id(0);
        let img = Arc::new(TerminalImage {
            id,
            width,
            height,
            bgra: Arc::new(bgra),
        });
        self.insert_image(img, is_anonymous);

        let (cols, rows) = if preserve_aspect_ratio && req_cols > 0 && req_rows > 0 {
            // Fit inside `(req_cols, req_rows)` while preserving the image's natural aspect ratio.
            let cw = cell_w.max(1) as f32;
            let ch = cell_h.max(1) as f32;
            let box_w = req_cols as f32 * cw;
            let box_h = req_rows as f32 * ch;
            let scale = (box_w / width.max(1) as f32).min(box_h / height.max(1) as f32);
            let fit_cols = ((width as f32 * scale) / cw).ceil().max(1.0) as usize;
            let fit_rows = ((height as f32 * scale) / ch).ceil().max(1.0) as usize;
            (fit_cols.clamp(1, screen_cols.max(1)), fit_rows.clamp(1, 200))
        } else {
            compute_placement_cells(
                width,
                height,
                req_cols,
                req_rows,
                cell_w,
                cell_h,
                screen_cols,
            )
        };
        self.add_placement(StoredPlacement {
            image_id: id,
            placement_id: 0,
            line: cursor_line,
            col: cursor_col,
            cols,
            rows,
            z_index: 0,
            on_alt_screen,
        });
        GraphicsCommandOutcome {
            reply: None,
            cursor_advance_rows: rows,
            placed_cols: cols,
            dirty: true,
        }
    }

    /// Decode and place a DEC Sixel (`DCS P1;P2;P3 q <data> ST`) inline image payload.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_sixel(
        &mut self,
        payload: &[u8],
        default_bg_bgra: [u8; 4],
        cursor_line: i32,
        cursor_col: usize,
        cell_w: u16,
        cell_h: u16,
        screen_cols: usize,
        on_alt_screen: bool,
    ) -> GraphicsCommandOutcome {
        let Ok((width, height, bgra)) = crate::sixel::decode_sixel_to_bgra(payload, default_bg_bgra)
        else {
            return GraphicsCommandOutcome {
                reply: None,
                cursor_advance_rows: 0,
                placed_cols: 0,
                dirty: false,
            };
        };

        let (id, is_anonymous) = self.alloc_id(0);
        let img = Arc::new(TerminalImage {
            id,
            width,
            height,
            bgra: Arc::new(bgra),
        });
        self.insert_image(img, is_anonymous);

        let (cols, rows) =
            compute_placement_cells(width, height, 0, 0, cell_w, cell_h, screen_cols);
        self.add_placement(StoredPlacement {
            image_id: id,
            placement_id: 0,
            line: cursor_line,
            col: cursor_col,
            cols,
            rows,
            z_index: 0,
            on_alt_screen,
        });
        GraphicsCommandOutcome {
            reply: None,
            cursor_advance_rows: rows,
            placed_cols: cols,
            dirty: true,
        }
    }

    fn insert_image(&mut self, img: Arc<TerminalImage>, is_anonymous: bool) {
        const MAX_IMAGES: usize = 512;

        let id = img.id;
        let bytes = img.bgra.len().saturating_add(Self::PER_IMAGE_OVERHEAD_BYTES);

        self.remove_image(id);

        let mut evicted_any = false;
        while self.images.len() >= MAX_IMAGES
            || self.total_bytes.saturating_add(bytes) > MAX_TOTAL_GRAPHICS_BYTES
        {
            let Some(evict_id) = self.lru_order.pop_front() else {
                break;
            };
            self.anonymous_ids.remove(&evict_id);
            if let Some(evicted) = self.images.remove(&evict_id) {
                self.total_bytes = self.total_bytes.saturating_sub(
                    evicted
                        .bgra
                        .len()
                        .saturating_add(Self::PER_IMAGE_OVERHEAD_BYTES),
                );
                evicted_any = true;
            }
        }
        if evicted_any {
            self.placements
                .retain(|pl| self.images.contains_key(&pl.image_id));
        }

        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.images.insert(id, img);
        if is_anonymous {
            self.anonymous_ids.insert(id);
        }
        self.lru_order.push_back(id);
    }

    fn add_placement(&mut self, pl: StoredPlacement) {
        if pl.placement_id != 0 {
            self.placements
                .retain(|existing| !(existing.image_id == pl.image_id && existing.placement_id == pl.placement_id));
        }
        if self.placements.len() >= MAX_PLACEMENTS {
            self.placements.remove(0);
            self.prune_orphaned_anonymous_images();
        }
        self.placements.push(pl);
    }

    fn delete_by_spec(
        &mut self,
        params: &GraphicsParams,
        cursor_line: i32,
        cursor_col: usize,
        on_alt_screen: bool,
    ) -> bool {
        let before_pl = self.placements.len();
        let before_img = self.images.len();
        let free_data = params.delete_spec.is_ascii_uppercase();
        let mut candidate_ids: Vec<u32> = Vec::new();

        match params.delete_spec.to_ascii_lowercase() {
            'a' => {
                self.placements.retain(|pl| {
                    if pl.on_alt_screen == on_alt_screen {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
                if free_data {
                    // Also collect unplaced images so `d=A` frees stored images with no placements.
                    for &id in self.images.keys() {
                        if !self.placements.iter().any(|pl| pl.image_id == id) {
                            candidate_ids.push(id);
                        }
                    }
                }
            }
            'i' => {
                let id = params.image_id;
                if params.placement_id != 0 {
                    self.placements.retain(|pl| {
                        !(pl.image_id == id && pl.placement_id == params.placement_id)
                    });
                } else {
                    self.placements.retain(|pl| pl.image_id != id);
                }
                candidate_ids.push(id);
            }
            'c' => {
                self.placements.retain(|pl| {
                    if pl.on_alt_screen != on_alt_screen {
                        return true;
                    }
                    let in_row =
                        cursor_line >= pl.line && cursor_line < pl.line + pl.rows as i32;
                    let in_col = cursor_col >= pl.col && cursor_col < pl.col + pl.cols;
                    if in_row && in_col {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
            }
            'p' => {
                let target_col = params.cell_x.saturating_sub(1) as usize;
                let target_row = params.cell_y.saturating_sub(1) as i32;
                self.placements.retain(|pl| {
                    if pl.on_alt_screen != on_alt_screen {
                        return true;
                    }
                    let in_row = target_row >= pl.line && target_row < pl.line + pl.rows as i32;
                    let in_col = target_col >= pl.col && target_col < pl.col + pl.cols;
                    if in_row && in_col {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
            }
            'x' => {
                let target_col = params.cell_x.saturating_sub(1) as usize;
                self.placements.retain(|pl| {
                    if pl.on_alt_screen != on_alt_screen {
                        return true;
                    }
                    if target_col >= pl.col && target_col < pl.col + pl.cols {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
            }
            'y' => {
                let target_row = params.cell_y.saturating_sub(1) as i32;
                self.placements.retain(|pl| {
                    if pl.on_alt_screen != on_alt_screen {
                        return true;
                    }
                    if target_row >= pl.line && target_row < pl.line + pl.rows as i32 {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
            }
            'z' => {
                let target_z = params.z_index;
                self.placements.retain(|pl| {
                    if pl.on_alt_screen != on_alt_screen {
                        return true;
                    }
                    if pl.z_index == target_z {
                        candidate_ids.push(pl.image_id);
                        false
                    } else {
                        true
                    }
                });
            }
            _ => {}
        }

        if free_data {
            for id in candidate_ids {
                if !self.placements.iter().any(|pl| pl.image_id == id) {
                    self.remove_image(id);
                }
            }
        }
        self.prune_orphaned_anonymous_images();

        before_pl != self.placements.len() || before_img != self.images.len()
    }
}

fn format_reply(
    image_id: u32,
    placement_id: u32,
    quiet: u8,
    result: Result<(), &str>,
) -> Option<Vec<u8>> {
    match (quiet, result) {
        (2, _) => None,
        (1, Ok(())) => None,
        (_, Ok(())) => {
            if image_id == 0 && placement_id == 0 {
                return None;
            }
            let mut resp = String::from("\x1b_G");
            if image_id != 0 {
                resp.push_str(&format!("i={image_id}"));
            }
            if placement_id != 0 {
                if image_id != 0 {
                    resp.push(',');
                }
                resp.push_str(&format!("p={placement_id}"));
            }
            resp.push_str(";OK\x1b\\");
            Some(resp.into_bytes())
        }
        (_, Err(err)) => {
            let mut resp = String::from("\x1b_G");
            if image_id != 0 {
                resp.push_str(&format!("i={image_id}"));
            }
            if placement_id != 0 {
                if image_id != 0 {
                    resp.push(',');
                }
                resp.push_str(&format!("p={placement_id}"));
            }
            resp.push(';');
            resp.push_str(err);
            resp.push_str("\x1b\\");
            Some(resp.into_bytes())
        }
    }
}

fn parse_osc1337_dimension(spec: &str, cell_px: u16, total_cells: usize) -> u32 {
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        return 0;
    }
    if let Some(px_str) = spec.strip_suffix("px") {
        let px = px_str.parse::<u32>().unwrap_or(0);
        if px == 0 {
            return 0;
        }
        return px.div_ceil(u32::from(cell_px.max(1))).clamp(1, 512);
    }
    if let Some(pct_str) = spec.strip_suffix('%') {
        let pct = pct_str.parse::<u32>().unwrap_or(0).min(100);
        if pct == 0 {
            return 0;
        }
        return (((total_cells.max(1) as u32) * pct) / 100).clamp(1, 512);
    }
    spec.parse::<u32>().unwrap_or(0).min(512)
}

fn compute_placement_cells(
    width: u32,
    height: u32,
    req_cols: u32,
    req_rows: u32,
    cell_w: u16,
    cell_h: u16,
    screen_cols: usize,
) -> (usize, usize) {
    let cw = (cell_w.max(1)) as f32;
    let ch = (cell_h.max(1)) as f32;
    let max_cols = screen_cols.max(1);

    let (cols, rows) = match (req_cols, req_rows) {
        (c, r) if c > 0 && r > 0 => (c as usize, r as usize),
        (c, 0) if c > 0 => {
            let target_w = c as f32 * cw;
            let scaled_h = target_w * (height as f32 / width.max(1) as f32);
            (c as usize, (scaled_h / ch).ceil().max(1.0) as usize)
        }
        (0, r) if r > 0 => {
            let target_h = r as f32 * ch;
            let scaled_w = target_h * (width as f32 / height.max(1) as f32);
            ((scaled_w / cw).ceil().max(1.0) as usize, r as usize)
        }
        _ => {
            let natural_cols = (width as f32 / cw).ceil().max(1.0) as usize;
            if natural_cols > max_cols {
                let scale = (max_cols as f32 * cw) / width.max(1) as f32;
                let scaled_rows = ((height as f32 * scale) / ch).ceil().max(1.0) as usize;
                (max_cols, scaled_rows)
            } else {
                let natural_rows = (height as f32 / ch).ceil().max(1.0) as usize;
                (natural_cols, natural_rows)
            }
        }
    };
    (cols.clamp(1, max_cols), rows.clamp(1, 200))
}

fn decode_image_payload(params: &GraphicsParams, b64: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let decoded = match BASE64.decode(b64) {
        Ok(d) => d,
        Err(_) if b64.iter().any(u8::is_ascii_whitespace) => {
            let stripped: Vec<u8> = b64
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            BASE64
                .decode(&stripped)
                .map_err(|_| "EINVAL:invalid base64 payload".to_string())?
        }
        Err(_) => return Err("EINVAL:invalid base64 payload".to_string()),
    };

    decode_decoded_bytes(params, decoded)
}

fn decode_decoded_bytes(
    params: &GraphicsParams,
    decoded: Vec<u8>,
) -> Result<(u32, u32, Vec<u8>), String> {
    let raw_bytes = if params.compression == 'z' {
        let mut decoder = ZlibDecoder::new(decoded.as_slice());
        let mut out = Vec::new();
        decoder
            .by_ref()
            .take(MAX_SINGLE_IMAGE_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|_| "EINVAL:invalid zlib stream".to_string())?;
        if out.len() > MAX_SINGLE_IMAGE_BYTES {
            return Err("EFBIG:decompressed image exceeds 16 MiB limit".to_string());
        }
        out
    } else {
        decoded
    };

    match params.format {
        100 => decode_png_to_bgra(&raw_bytes),
        32 => decode_raw_rgba_to_bgra(params.src_width, params.src_height, raw_bytes),
        24 => decode_raw_rgb_to_bgra(params.src_width, params.src_height, &raw_bytes),
        _ => Err("ENOTSUP:unsupported pixel format".to_string()),
    }
}

fn validate_dimensions(width: u32, height: u32) -> Result<usize, String> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err("EINVAL:image dimensions out of bounds".to_string());
    }
    let total = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "EFBIG:image size overflow".to_string())?;
    if total > MAX_SINGLE_IMAGE_BYTES {
        return Err("EFBIG:image exceeds 16 MiB decoded limit".to_string());
    }
    Ok(total)
}

fn decode_raw_rgba_to_bgra(
    width: u32,
    height: u32,
    mut raw: Vec<u8>,
) -> Result<(u32, u32, Vec<u8>), String> {
    let expected = validate_dimensions(width, height)?;
    if raw.len() < expected {
        return Err("EINVAL:truncated RGBA image payload".to_string());
    }
    raw.truncate(expected);
    for px in raw.as_chunks_mut::<4>().0 {
        let v = u32::from_ne_bytes(*px);
        *px = ((v & 0xFF00_FF00) | ((v & 0x00FF_0000) >> 16) | ((v & 0x0000_00FF) << 16))
            .to_ne_bytes();
    }
    Ok((width, height, raw))
}

fn decode_raw_rgb_to_bgra(
    width: u32,
    height: u32,
    raw: &[u8],
) -> Result<(u32, u32, Vec<u8>), String> {
    let expected_bgra = validate_dimensions(width, height)?;
    let expected_rgb = (expected_bgra / 4) * 3;
    if raw.len() < expected_rgb {
        return Err("EINVAL:truncated RGB image payload".to_string());
    }
    let mut bgra = Vec::with_capacity(expected_bgra);
    for px in raw[..expected_rgb].as_chunks::<3>().0 {
        bgra.push(px[2]);
        bgra.push(px[1]);
        bgra.push(px[0]);
        bgra.push(255);
    }
    Ok((width, height, bgra))
}

fn decode_png_to_bgra(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let mut decoder = png::Decoder::new_with_limits(
        std::io::Cursor::new(bytes),
        png::Limits {
            bytes: MAX_SINGLE_IMAGE_BYTES,
        },
    );
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|_| "EINVAL:invalid PNG header".to_string())?;
    let info = reader.info();
    let width = info.width;
    let height = info.height;
    let expected_bgra = validate_dimensions(width, height)?;

    let buf_len = reader
        .output_buffer_size()
        .ok_or_else(|| "EFBIG:PNG buffer overflow".to_string())?;
    if buf_len > MAX_SINGLE_IMAGE_BYTES {
        return Err("EFBIG:PNG exceeds 16 MiB decoded limit".to_string());
    }
    let mut buf = vec![0u8; buf_len];
    let frame = reader
        .next_frame(&mut buf)
        .map_err(|_| "EINVAL:corrupt PNG image data".to_string())?;
    let frame_size = frame.buffer_size();
    if frame.color_type == png::ColorType::Rgba {
        buf.truncate(frame_size);
        for px in buf.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
        }
        if buf.len() != expected_bgra {
            return Err("EINVAL:unexpected PNG RGBA frame size".to_string());
        }
        return Ok((width, height, buf));
    }

    let src = &buf[..frame_size];
    let mut bgra = Vec::with_capacity(expected_bgra);
    match frame.color_type {
        png::ColorType::Rgba => unreachable!(),
        png::ColorType::Rgb => {
            for px in src.as_chunks::<3>().0 {
                bgra.push(px[2]);
                bgra.push(px[1]);
                bgra.push(px[0]);
                bgra.push(255);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in src.as_chunks::<2>().0 {
                bgra.push(px[0]);
                bgra.push(px[0]);
                bgra.push(px[0]);
                bgra.push(px[1]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in src {
                bgra.push(g);
                bgra.push(g);
                bgra.push(g);
                bgra.push(255);
            }
        }
        png::ColorType::Indexed => {
            return Err("EINVAL:unexpected unexpanded indexed PNG".to_string());
        }
    }
    if bgra.len() != expected_bgra {
        return Err("EINVAL:decoded PNG size mismatch".to_string());
    }
    Ok((width, height, bgra))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_query_transmit_display_and_delete_for_rgba_and_png() {
        let mut store = GraphicsStore::new();

        // 1x1 red RGBA pixel: [255, 0, 0, 255] -> base64 "/wAA/w=="
        let px_b64 = BASE64.encode([255u8, 0, 0, 255]);

        // Capability query (a=q) returns OK without storing image.
        let q_cmd = format!("a=q,i=42,s=1,v=1,f=32;{px_b64}");
        let q_out = store.handle_apc_command(q_cmd.as_bytes(), 0, 0, 8, 16, 80, false);
        assert_eq!(q_out.reply, Some(b"\x1b_Gi=42;OK\x1b\\".to_vec()));
        assert!(!q_out.dirty);
        assert!(store.live_image_ids().is_empty());

        // Transmit & display (a=T) stores BGRA pixel [0, 0, 255, 255] and places it.
        let t_cmd = format!("a=T,i=7,s=1,v=1,f=32,c=2,r=2;{px_b64}");
        let t_out = store.handle_apc_command(t_cmd.as_bytes(), 3, 5, 8, 16, 80, false);
        assert_eq!(t_out.reply, Some(b"\x1b_Gi=7;OK\x1b\\".to_vec()));
        assert!(t_out.dirty);
        assert_eq!(t_out.cursor_advance_rows, 2);

        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].row, 3);
        assert_eq!(visible[0].col, 5);
        assert_eq!(visible[0].image.bgra.as_slice(), &[0, 0, 255, 255]);

        // Primary-screen placements must never leak onto the alternate screen (`vim`/`htop`).
        store.visible_placements(0, 24, true, &mut visible);
        assert!(visible.is_empty());

        // Scroll shifts placement up into scrollback.
        store.on_scroll(2, -100, false);
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible[0].row, 1);

        // Delete all + free data (d=A).
        let d_out = store.handle_apc_command(b"a=d,d=A", 0, 0, 8, 16, 80, false);
        assert!(d_out.dirty);
        assert!(store.live_image_ids().is_empty());
    }

    #[test]
    fn frees_orphaned_anonymous_images_and_isolates_alt_screen_deletes() {
        let mut store = GraphicsStore::new();
        let px_b64 = BASE64.encode([255u8, 0, 0, 255]);

        // Place a named image on primary screen and an anonymous image on alt screen.
        let primary_cmd = format!("a=T,i=7,s=1,v=1,f=32,c=2,r=2;{px_b64}");
        store.handle_apc_command(primary_cmd.as_bytes(), 1, 0, 8, 16, 80, false);
        let alt_anon_cmd = format!("a=T,s=1,v=1,f=32,c=2,r=2;{px_b64}");
        store.handle_apc_command(alt_anon_cmd.as_bytes(), 0, 0, 8, 16, 80, true);
        assert_eq!(store.live_image_ids().len(), 2);

        // Deleting all on alt screen (`d=A`) must NOT wipe primary screen placements/images.
        store.handle_apc_command(b"a=d,d=A", 0, 0, 8, 16, 80, true);
        assert_eq!(store.live_image_ids(), vec![7]);
        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);

        // Alt-screen anonymous image scrolls off top without scrollback and is freed automatically.
        store.handle_apc_command(alt_anon_cmd.as_bytes(), 0, 0, 8, 16, 80, true);
        assert_eq!(store.live_image_ids().len(), 2);
        store.on_scroll(2, 0, true);
        assert_eq!(store.live_image_ids(), vec![7]);

        // Primary-screen anonymous image scrolled off history is freed automatically.
        store.handle_apc_command(alt_anon_cmd.as_bytes(), 0, 0, 8, 16, 80, false);
        assert_eq!(store.live_image_ids().len(), 2);
        store.on_scroll(10, -5, false);
        assert_eq!(store.live_image_ids().len(), 1);

        // ED 3 (`clear_scrollback_placements`) removes placements in erased history and unplaced images.
        store.on_scroll(2, -100, false);
        assert!(store.clear_scrollback_placements());
        assert!(store.live_image_ids().is_empty());
    }

    #[test]
    fn refuses_local_file_medium_and_oversized_dimensions() {
        let mut store = GraphicsStore::new();
        let file_cmd = b"a=T,t=f,i=9,f=100;L2V0Yy9wYXNzd2Q=";
        let out = store.handle_apc_command(file_cmd, 0, 0, 8, 16, 80, false);
        let reply = String::from_utf8(out.reply.unwrap()).unwrap();
        assert!(reply.contains("ENOTSUP"));
        assert!(store.live_image_ids().is_empty());

        let huge_cmd = b"a=T,i=10,s=9999,v=9999,f=32;AAAA";
        let out2 = store.handle_apc_command(huge_cmd, 0, 0, 8, 16, 80, false);
        let reply2 = String::from_utf8(out2.reply.unwrap()).unwrap();
        assert!(reply2.contains("EINVAL"));
    }

    #[test]
    fn decodes_chunked_png_payload() {
        // Build a valid 2x2 PNG in memory.
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, 2, 2);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut writer = enc.write_header().unwrap();
            let rgba = [10u8, 20, 30, 255].repeat(4);
            writer.write_image_data(&rgba).unwrap();
        }
        let b64 = BASE64.encode(&png_bytes);
        let mid = b64.len() / 2;

        let mut store = GraphicsStore::new();
        let c1 = format!("a=T,f=100,i=11,m=1;{}", &b64[..mid]);
        let r1 = store.handle_apc_command(c1.as_bytes(), 0, 0, 8, 16, 80, false);
        assert!(!r1.dirty);
        assert!(r1.reply.is_none());

        let c2 = format!("m=0;{}", &b64[mid..]);
        let r2 = store.handle_apc_command(c2.as_bytes(), 0, 0, 8, 16, 80, false);
        assert!(r2.dirty);
        assert_eq!(r2.reply, Some(b"\x1b_Gi=11;OK\x1b\\".to_vec()));

        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].image.width, 2);
        assert_eq!(visible[0].image.height, 2);
        // RGBA [10, 20, 30, 255] -> BGRA [30, 20, 10, 255]
        assert_eq!(&visible[0].image.bgra[..4], &[30, 20, 10, 255]);
    }

    #[test]
    fn decodes_osc1337_inline_png_image() {
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, 4, 4);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut writer = enc.write_header().unwrap();
            let rgba = [200u8, 100, 50, 255].repeat(16);
            writer.write_image_data(&rgba).unwrap();
        }
        let b64 = BASE64.encode(&png_bytes);
        let payload = format!("inline=1;width=10;height=4;preserveAspectRatio=0:{b64}");

        let mut store = GraphicsStore::new();
        let out = store.handle_osc1337_file(payload.as_bytes(), 2, 0, 8, 16, 80, 24, false);
        assert!(out.dirty);
        assert_eq!(out.cursor_advance_rows, 4);

        let mut visible = Vec::new();
        store.visible_placements(0, 24, false, &mut visible);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].cols, 10);
        assert_eq!(visible[0].rows, 4);
        assert_eq!(&visible[0].image.bgra[..4], &[50, 100, 200, 255]);

        // Percentage height scales against actual `screen_rows` (50% of 24 = 12 rows, not 30).
        let pct_payload = format!("inline=1;height=50%:{b64}");
        let out_pct = store.handle_osc1337_file(pct_payload.as_bytes(), 0, 0, 8, 16, 80, 24, false);
        assert_eq!(out_pct.cursor_advance_rows, 12);
    }

    #[test]
    fn decodes_zlib_rgba_rejects_zlib_bomb_and_evicts_lru_on_memory_cap() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write as _;

        let mut store = GraphicsStore::new();

        // 1. Valid zlib-compressed 2x2 RGBA (`o=z,f=32,s=2,v=2`).
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&[
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 10, 20, 30, 255,
        ])
        .unwrap();
        let z_b64 = BASE64.encode(enc.finish().unwrap());
        let z_cmd = format!("a=T,i=50,f=32,s=2,v=2,o=z;{z_b64}");
        let out = store.handle_apc_command(z_cmd.as_bytes(), 0, 0, 8, 16, 80, false);
        assert_eq!(out.reply, Some(b"\x1b_Gi=50;OK\x1b\\".to_vec()));
        assert!(out.dirty);

        // 2. Zlib decompression bomb (> MAX_SINGLE_IMAGE_BYTES = 16 MiB) must be rejected cleanly.
        let mut bomb_enc = ZlibEncoder::new(Vec::new(), Compression::best());
        let zeros = vec![0u8; 256 * 1024];
        for _ in 0..68 {
            // 17 MiB uncompressed -> ~17 KiB compressed
            bomb_enc.write_all(&zeros).unwrap();
        }
        let bomb_b64 = BASE64.encode(bomb_enc.finish().unwrap());
        let bomb_cmd = format!("a=T,i=51,f=32,s=2048,v=2048,o=z;{bomb_b64}");
        let bomb_out = store.handle_apc_command(bomb_cmd.as_bytes(), 0, 0, 8, 16, 80, false);
        assert!(!bomb_out.dirty);
        let bomb_reply = String::from_utf8(bomb_out.reply.unwrap()).unwrap();
        assert!(
            bomb_reply.contains("EFBIG") || bomb_reply.contains("EINVAL"),
            "expected bomb error reply, got {bomb_reply:?}"
        );
        assert!(!store.live_image_ids().contains(&51));

        // 3. Memory-cap LRU eviction: inserting five 16 MiB images exceeds 64 MiB cap and evicts oldest.
        store.handle_apc_command(b"a=d,d=A", 0, 0, 8, 16, 80, false);
        let big = vec![0x42u8; 16 * 1024 * 1024]; // 2048x2048 RGBA = 16 MiB
        for id in 100u32..105 {
            store.insert_image(
                Arc::new(TerminalImage {
                    id,
                    width: 2048,
                    height: 2048,
                    bgra: Arc::new(big.clone()),
                }),
                false,
            );
        }
        assert!(
            store.total_bytes <= MAX_TOTAL_GRAPHICS_BYTES,
            "total_bytes={} exceeded cap={}",
            store.total_bytes,
            MAX_TOTAL_GRAPHICS_BYTES
        );
        assert!(
            !store.live_image_ids().contains(&100),
            "oldest image (id=100) must be evicted by LRU"
        );
        assert!(store.live_image_ids().contains(&104));
    }
}
