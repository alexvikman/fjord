//! Memory-bounded, two-pass DEC Sixel graphics decoder (`DCS P1;P2;P3 q <data> ST`).
//!
//! Decodes Sixel payloads directly into BGRA8 pixel buffers compatible with Fjord's GPU inline
//! image pipeline (`GraphicsStore`), enforcing strict dimension (`MAX_IMAGE_DIM`) and memory
//! (`MAX_SINGLE_IMAGE_BYTES`) caps before allocating any pixel buffer.
//!
//! Supported DEC Sixel features:
//! - Header parameters `P1;P2;P3 q` (including `P2 = 1` transparent vs `P2 = 0/2` opaque background)
//! - Raster attributes `"Pan;Pad;Ph;Pv`
//! - Repeat introducer `!<count><sixel-char>` (bounded against overflow/DoS)
//! - Color registers `#Pc` (up to 1024 registers, initialized with standard VT340 16-color palette)
//! - Color definitions in HLS (`#Pc;1;H;L;S`, VT340 hue orientation) and RGB (`#Pc;2;R;G;B`)
//! - Graphics carriage return (`$`) and graphics new line (`-`)

use crate::graphics::{MAX_IMAGE_DIM, MAX_SINGLE_IMAGE_BYTES};

/// Number of Sixel color registers supported (also reported via `XTSMGRAPHICS`).
pub const SIXEL_COLOR_REGISTERS: usize = 1024;

/// Maximum pixels allowed in a single decoded Sixel image (`16 MiB / 4 bytes`).
const MAX_SIXEL_PIXELS: usize = MAX_SINGLE_IMAGE_BYTES / 4;

/// Standard VT340 initial 16-color palette (BGRA8).
const VT340_DEFAULT_PALETTE: [[u8; 4]; 16] = [
    [0, 0, 0, 255],       // 0: Black
    [204, 51, 51, 255],   // 1: Blue (R=20%, G=20%, B=80%)
    [51, 51, 204, 255],   // 2: Red (R=80%, G=20%, B=20%)
    [51, 204, 51, 255],   // 3: Green (R=20%, G=80%, B=20%)
    [204, 51, 204, 255],  // 4: Magenta (R=80%, G=20%, B=80%)
    [204, 204, 51, 255],  // 5: Cyan (R=20%, G=80%, B=80%)
    [51, 204, 204, 255],  // 6: Yellow (R=80%, G=80%, B=20%)
    [136, 136, 136, 255], // 7: Gray 50%
    [68, 68, 68, 255],    // 8: Gray 25%
    [204, 102, 102, 255], // 9: Light Blue
    [102, 102, 204, 255], // 10: Light Red
    [102, 204, 102, 255], // 11: Light Green
    [204, 102, 204, 255], // 12: Light Magenta
    [204, 204, 102, 255], // 13: Light Cyan
    [102, 204, 204, 255], // 14: Light Yellow
    [204, 204, 204, 255], // 15: Gray 75%
];

/// Returns `true` when `dcs_buf` starts with a valid Sixel DCS header (`[0-9;]*q`).
pub(crate) fn is_sixel_dcs_payload(dcs_buf: &[u8]) -> bool {
    let Some(q_pos) = dcs_buf.iter().position(|&b| b == b'q') else {
        return false;
    };
    dcs_buf[..q_pos]
        .iter()
        .all(|&b| b.is_ascii_digit() || b == b';')
}

/// Returns `true` when `dcs_buf` could still become or already is a Sixel DCS sequence.
pub(crate) fn is_sixel_dcs_prefix(dcs_buf: &[u8]) -> bool {
    for &b in dcs_buf {
        if b == b'q' {
            return true;
        }
        if !b.is_ascii_digit() && b != b';' {
            return false;
        }
    }
    false
}

/// Parse a complete Sixel DCS payload (`<params>q<sixel-data>`) into `(width, height, bgra)`.
pub(crate) fn decode_sixel_to_bgra(
    raw: &[u8],
    default_bg_bgra: [u8; 4],
) -> Result<(u32, u32, Vec<u8>), String> {
    let Some(q_pos) = raw.iter().position(|&b| b == b'q') else {
        return Err("EINVAL:missing sixel introducer 'q'".to_string());
    };
    let header = &raw[..q_pos];
    let data = &raw[q_pos + 1..];

    // Parse header `P1;P2;P3`: P2 == 1 selects transparent background.
    let mut header_params = header.split(|&b| b == b';');
    let _p1 = header_params.next().and_then(parse_u32).unwrap_or(0);
    let p2 = header_params.next().and_then(parse_u32).unwrap_or(0);
    let transparent_bg = p2 == 1;

    // Pass 1: determine exact image dimensions without allocating pixel memory.
    let (width, height) = measure_sixel_dimensions(data)?;
    if width == 0 || height == 0 {
        return Err("EINVAL:empty sixel image".to_string());
    }
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err("EFBIG:sixel image dimensions exceed limit".to_string());
    }
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| "EFBIG:sixel pixel count overflow".to_string())?;
    if pixel_count > MAX_SIXEL_PIXELS {
        return Err("EFBIG:sixel image exceeds memory limit".to_string());
    }

    let bg = if transparent_bg {
        [0, 0, 0, 0]
    } else {
        default_bg_bgra
    };
    let mut bgra = vec![0u8; pixel_count * 4];
    // Cap total pixel writes across graphics carriage-return (`$`) overprint repeats so a
    // malicious `!4096~$` payload cannot amplify into billions of CPU pixel writes.
    const MAX_SIXEL_PIXEL_OPS: usize = MAX_SIXEL_PIXELS * 4;
    let mut pixel_ops: usize = 0;
    if bg != [0, 0, 0, 0] {
        for chunk in bgra.as_chunks_mut::<4>().0 {
            *chunk = bg;
        }
    }

    // Pass 2: decode colors & sixel pixels directly into the flat BGRA buffer.
    let mut palette = [[0u8, 0, 0, 255]; SIXEL_COLOR_REGISTERS];
    palette[..16].copy_from_slice(&VT340_DEFAULT_PALETTE);
    let mut active_color: usize = 0;

    let mut x: usize = 0;
    let mut y: usize = 0;
    let w = width as usize;
    let h = height as usize;

    let mut i = 0usize;
    while i < data.len() {
        match data[i] {
            // Graphics Carriage Return
            b'$' => {
                x = 0;
                i += 1;
            }
            // Graphics New Line
            b'-' => {
                x = 0;
                y = y.saturating_add(6);
                i += 1;
            }
            // Raster attributes `"Pan;Pad;Ph;Pv` (already accounted for in pass 1)
            b'"' => {
                i += 1;
                i = skip_params(data, i);
            }
            // Color selector or definition `#Pc[;Pu;Px;Py;Pz]`
            b'#' => {
                i += 1;
                let (params, next_i) = read_params::<5>(data, i);
                i = next_i;
                if let Some(reg) = params[0] {
                    let reg_idx = (reg as usize) % SIXEL_COLOR_REGISTERS;
                    active_color = reg_idx;
                    if let (Some(space), Some(c1), Some(c2), Some(c3)) =
                        (params[1], params[2], params[3], params[4])
                    {
                        match space {
                            1 => palette[reg_idx] = hls_to_bgra(c1, c2, c3),
                            2 => palette[reg_idx] = rgb_pct_to_bgra(c1, c2, c3),
                            _ => {}
                        }
                    }
                }
            }
            // Repeat introducer `!<count><sixel-char>`
            b'!' => {
                i += 1;
                let (count_opt, next_i) = read_number(data, i);
                i = next_i;
                let count = (count_opt.unwrap_or(1).max(1) as usize).min(w);
                if i < data.len() && (0x3f..=0x7e).contains(&data[i]) {
                    let bits = data[i] - 0x3f;
                    i += 1;
                    let color = palette[active_color];
                    if bits != 0 && y < h {
                        let draw_count = count.min(w.saturating_sub(x));
                        let bit_count = bits.count_ones() as usize;
                        pixel_ops = pixel_ops.saturating_add(draw_count.saturating_mul(bit_count));
                        if pixel_ops > MAX_SIXEL_PIXEL_OPS {
                            return Err("EFBIG:sixel draw budget exceeded".to_string());
                        }
                        for bit in 0..6usize {
                            if (bits & (1 << bit)) != 0 {
                                let py = y + bit;
                                if py < h {
                                    let row_off = py * w;
                                    for dx in 0..draw_count {
                                        let px = x + dx;
                                        let off = (row_off + px) * 4;
                                        bgra[off..off + 4].copy_from_slice(&color);
                                    }
                                }
                            }
                        }
                    }
                    x = x.saturating_add(count).min(MAX_IMAGE_DIM as usize);
                }
            }
            // Single sixel data byte (`'?'..='~'`)
            b @ 0x3f..=0x7e => {
                let bits = b - 0x3f;
                i += 1;
                if bits != 0 && x < w && y < h {
                    pixel_ops = pixel_ops.saturating_add(bits.count_ones() as usize);
                    if pixel_ops > MAX_SIXEL_PIXEL_OPS {
                        return Err("EFBIG:sixel draw budget exceeded".to_string());
                    }
                    let color = palette[active_color];
                    for bit in 0..6usize {
                        if (bits & (1 << bit)) != 0 {
                            let py = y + bit;
                            if py < h {
                                let off = (py * w + x) * 4;
                                bgra[off..off + 4].copy_from_slice(&color);
                            }
                        }
                    }
                }
                x = x.saturating_add(1).min(MAX_IMAGE_DIM as usize);
            }
            // Ignore whitespace / unknown control bytes inside sixel stream.
            _ => {
                i += 1;
            }
        }
    }

    Ok((width, height, bgra))
}

fn measure_sixel_dimensions(data: &[u8]) -> Result<(u32, u32), String> {
    let mut raster_w: u32 = 0;
    let mut raster_h: u32 = 0;
    let mut x: u32 = 0;
    let mut y: u32 = 0;
    let mut max_x: u32 = 0;
    let mut max_y: u32 = 0;

    let mut i = 0usize;
    while i < data.len() {
        match data[i] {
            b'$' => {
                x = 0;
                i += 1;
            }
            b'-' => {
                x = 0;
                y = y.saturating_add(6);
                i += 1;
            }
            b'"' => {
                i += 1;
                let (params, next_i) = read_params::<4>(data, i);
                i = next_i;
                if let Some(ph) = params[2]
                    && ph > 0
                {
                    if ph > MAX_IMAGE_DIM {
                        return Err("EFBIG:sixel raster width exceeds limit".to_string());
                    }
                    raster_w = raster_w.max(ph);
                }
                if let Some(pv) = params[3]
                    && pv > 0
                {
                    if pv > MAX_IMAGE_DIM {
                        return Err("EFBIG:sixel raster height exceeds limit".to_string());
                    }
                    raster_h = raster_h.max(pv);
                }
            }
            b'#' => {
                i += 1;
                i = skip_params(data, i);
            }
            b'!' => {
                i += 1;
                let (count_opt, next_i) = read_number(data, i);
                i = next_i;
                let count = count_opt.unwrap_or(1).max(1);
                if i < data.len() && (0x3f..=0x7e).contains(&data[i]) {
                    let bits = data[i] - 0x3f;
                    i += 1;
                    let next_x = x.saturating_add(count);
                    if next_x > MAX_IMAGE_DIM {
                        return Err("EFBIG:sixel width exceeds limit".to_string());
                    }
                    x = next_x;
                    max_x = max_x.max(x);
                    if bits != 0 {
                        let top_bit = 6 - (bits.leading_zeros().saturating_sub(2));
                        let needed_y = y.saturating_add(top_bit);
                        if needed_y > MAX_IMAGE_DIM {
                            return Err("EFBIG:sixel height exceeds limit".to_string());
                        }
                        max_y = max_y.max(needed_y);
                    } else if y < MAX_IMAGE_DIM {
                        max_y = max_y.max(y.saturating_add(1));
                    }
                }
            }
            b @ 0x3f..=0x7e => {
                let bits = b - 0x3f;
                i += 1;
                x = x.saturating_add(1);
                if x > MAX_IMAGE_DIM {
                    return Err("EFBIG:sixel width exceeds limit".to_string());
                }
                max_x = max_x.max(x);
                if bits != 0 {
                    let top_bit = 6 - (bits.leading_zeros().saturating_sub(2));
                    let needed_y = y.saturating_add(top_bit);
                    if needed_y > MAX_IMAGE_DIM {
                        return Err("EFBIG:sixel height exceeds limit".to_string());
                    }
                    max_y = max_y.max(needed_y);
                } else if y < MAX_IMAGE_DIM {
                    max_y = max_y.max(y.saturating_add(1));
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    let width = max_x.max(raster_w);
    let height = max_y.max(raster_h);
    Ok((width, height))
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.saturating_mul(10).saturating_add(u32::from(b - b'0'));
    }
    Some(val)
}

fn read_number(data: &[u8], mut i: usize) -> (Option<u32>, usize) {
    let start = i;
    let mut val = 0u32;
    while i < data.len() && data[i].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(u32::from(data[i] - b'0'));
        i += 1;
    }
    if i == start {
        (None, i)
    } else {
        (Some(val), i)
    }
}

fn read_params<const N: usize>(data: &[u8], mut i: usize) -> ([Option<u32>; N], usize) {
    let mut out = [None; N];
    let mut slot = 0usize;
    loop {
        let (num, next_i) = read_number(data, i);
        i = next_i;
        if slot < N {
            out[slot] = num;
            slot += 1;
        }
        if i < data.len() && data[i] == b';' {
            i += 1;
        } else {
            break;
        }
    }
    (out, i)
}

fn skip_params(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && (data[i].is_ascii_digit() || data[i] == b';') {
        i += 1;
    }
    i
}

#[inline]
fn rgb_pct_to_bgra(r: u32, g: u32, b: u32) -> [u8; 4] {
    let scale = |v: u32| -> u8 { ((v.min(100) * 255 + 50) / 100) as u8 };
    [scale(b), scale(g), scale(r), 255]
}

/// Convert VT340 HLS (`H: 0..=360` with Blue=0°, Red=120°, Green=240°; `L,S: 0..=100`) to BGRA8.
fn hls_to_bgra(h: u32, l: u32, s: u32) -> [u8; 4] {
    let l = (l.min(100) as f32) / 100.0;
    let s = (s.min(100) as f32) / 100.0;
    if s <= 0.0 {
        let v = (l * 255.0).round() as u8;
        return [v, v, v, 255];
    }
    let max = if l <= 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let min = 2.0 * l - max;
    // VT340 HLS places Blue at 0°, Red at 120°, Green at 240°.
    let h_deg = ((h % 360) + 240) % 360;
    let hue_to_rgb = |mut deg: f32| -> u8 {
        if deg < 0.0 {
            deg += 360.0;
        } else if deg >= 360.0 {
            deg -= 360.0;
        }
        let v = if deg < 60.0 {
            min + (max - min) * (deg / 60.0)
        } else if deg < 180.0 {
            max
        } else if deg < 240.0 {
            min + (max - min) * ((240.0 - deg) / 60.0)
        } else {
            min
        };
        (v.clamp(0.0, 1.0) * 255.0).round() as u8
    };
    let r = hue_to_rgb(h_deg as f32 + 120.0);
    let g = hue_to_rgb(h_deg as f32);
    let b = hue_to_rgb(h_deg as f32 - 120.0);
    [b, g, r, 255]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sixel_rgb_hls_rle_overprint_and_transparency() {
        // 4x6 image: 2 columns red (#1;2;100;0;0), 2 columns green (#2;1;240;50;100 = pure green in VT340 HLS),
        // with transparent background (P2 = 1) and RLE repeat `!2~` + overprint `$`.
        let payload = b"0;1;0q\"1;1;4;6#1;2;100;0;0#2;1;240;50;100#1!2~#2!2@";
        let (w, h, bgra) = decode_sixel_to_bgra(payload, [10, 20, 30, 255]).unwrap();
        assert_eq!((w, h), (4, 6));
        // Pixel (0, 0) and (1, 5): pure red -> BGRA [0, 0, 255, 255].
        assert_eq!(&bgra[0..4], &[0, 0, 255, 255]);
        assert_eq!(&bgra[(5 * 4 + 1) * 4..(5 * 4 + 1) * 4 + 4], &[0, 0, 255, 255]);
        // Pixel (2, 0): '@' = 0x40 - 0x3f = bit 0 set -> pure green [0, 255, 0, 255].
        assert_eq!(&bgra[2 * 4..2 * 4 + 4], &[0, 255, 0, 255]);
        // Pixel (2, 1): unset bit with P2=1 -> transparent [0, 0, 0, 0].
        assert_eq!(&bgra[(4 + 2) * 4..(4 + 2) * 4 + 4], &[0, 0, 0, 0]);

        // Opaque mode (P2=0) fills unwritten pixels with default_bg_bgra.
        let payload_opaque = b"0;0q#1;2;0;0;100#1@";
        let (w2, h2, bgra2) = decode_sixel_to_bgra(payload_opaque, [10, 20, 30, 255]).unwrap();
        assert_eq!((w2, h2), (1, 1));
        assert_eq!(&bgra2[0..4], &[255, 0, 0, 255]);

        // Overprint (`$`) and newline (`-`) draw two 6-px bands.
        let bands = b"q#1;2;100;0;0#1@#2;2;0;100;0$#2B-#1~";
        let (w3, h3, bgra3) = decode_sixel_to_bgra(bands, [0, 0, 0, 255]).unwrap();
        assert_eq!((w3, h3), (1, 12));
        // Row 0 = red, Row 1 = green ('B' = 0x42 - 0x3f = 3 -> bits 0 & 1 overwrites row 0+1 green), Row 6 = red.
        assert_eq!(&bgra3[0..4], &[0, 255, 0, 255]);
        assert_eq!(&bgra3[4..8], &[0, 255, 0, 255]);
        assert_eq!(&bgra3[6 * 4..6 * 4 + 4], &[0, 0, 255, 255]);
    }

    #[test]
    fn rejects_oversized_sixel_dos_payloads_before_allocation() {
        // Huge RLE repeat must be rejected in pass 1.
        assert!(decode_sixel_to_bgra(b"q!99999999~", [0, 0, 0, 255]).is_err());
        // Huge raster dimensions (4096x4096 = 64 MiB > 16 MiB cap) rejected cleanly.
        assert!(decode_sixel_to_bgra(b"q\"1;1;4096;4096~", [0, 0, 0, 255]).is_err());
        // Empty payload rejected.
        assert!(decode_sixel_to_bgra(b"q", [0, 0, 0, 255]).is_err());

        // Overprint CPU amplification bomb (`!4096~$` repeated thousands of times on a 4096x6 canvas)
        // must trip the cumulative pixel-op budget and fail cleanly.
        let mut bomb = Vec::from(&b"q#1;2;100;0;0"[..]);
        for _ in 0..800 {
            bomb.extend_from_slice(b"!4096~$");
        }
        assert!(decode_sixel_to_bgra(&bomb, [0, 0, 0, 255]).is_err());
    }
}
