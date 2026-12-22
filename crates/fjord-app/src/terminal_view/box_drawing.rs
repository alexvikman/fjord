//! Pixel-perfect GPU vector rendering for Unicode Box Drawing (`U+2500..=U+257F`) and
//! Block Elements (`U+2580..=U+259F`).
//!
//! Painting box borders, rounded corners, T-junctions, double lines, shade blocks, and quadrant
//! mosaics directly on snapped physical pixel boundaries eliminates the hairline gaps and font
//! metric mismatches common when TUI borders rely on font glyphs across varying line heights and
//! HiDPI scale factors.

use gpui::{Bounds, Hsla, PathBuilder, Pixels, Window, fill, point, px, size};

/// Returns `true` when `ch` is painted natively by the GPU box/block renderer instead of
/// being shaped through the platform font engine.
#[inline]
pub(super) fn is_gpu_box_char(ch: char) -> bool {
    matches!(ch, '\u{2500}'..='\u{259F}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    None,
    Light,
    Heavy,
    Double,
}

impl Arm {
    #[inline]
    fn is_some(self) -> bool {
        self != Self::None
    }
}

#[inline]
fn snap(v: f32, scale: f32) -> f32 {
    (v * scale).round() / scale
}

#[inline]
fn paint_rect(x0: f32, y0: f32, x1: f32, y1: f32, color: Hsla, window: &mut Window) {
    let w = x1 - x0;
    let h = y1 - y0;
    if w > 0.0 && h > 0.0 {
        window.paint_quad(fill(Bounds::new(point(px(x0), px(y0)), size(px(w), px(h))), color));
    }
}

/// Paint a box-drawing or block-element character cleanly inside `(x, y, cell_w, line_h)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn paint_box_or_block_char(
    ch: char,
    x: Pixels,
    y: Pixels,
    cell_w: Pixels,
    line_h: Pixels,
    scale: f32,
    color: Hsla,
    window: &mut Window,
) {
    let scale = scale.max(1.0);
    let xf = f32::from(x);
    let yf = f32::from(y);
    let wf = f32::from(cell_w);
    let hf = f32::from(line_h);

    // Snap adjacent cell boundaries identically so neighboring cells meet with zero gap or overlap.
    let x0 = snap(xf, scale);
    let x1 = snap(xf + wf, scale);
    let y0 = snap(yf, scale);
    let y1 = snap(yf + hf, scale);
    let cw = (x1 - x0).max(1.0 / scale);
    let ch_h = (y1 - y0).max(1.0 / scale);

    if ('\u{2580}'..='\u{259F}').contains(&ch) {
        paint_block_element(ch, x0, y0, x1, y1, cw, ch_h, scale, color, window);
        return;
    }

    let t_light = snap((hf * 0.08).max(1.0), scale).max(1.0 / scale);
    let t_heavy = snap(t_light * 2.0, scale).max(2.0 / scale);
    let cx = snap(x0 + cw * 0.5, scale);
    let cy = snap(y0 + ch_h * 0.5, scale);

    // Rounded corners (`╭ ╮ ╰ ╯`)
    if matches!(ch, '\u{256D}'..='\u{2570}') {
        paint_rounded_corner(ch, x0, y0, x1, y1, cx, cy, t_light, color, window);
        return;
    }

    // Diagonals (`╱ ╲ ╳`)
    if matches!(ch, '\u{2571}'..='\u{2573}') {
        paint_diagonal(ch, x0, y0, x1, y1, t_light, color, window);
        return;
    }

    // Dashed horizontal & vertical lines
    if let Some((horiz, count, heavy)) = dashed_spec(ch) {
        let thick = if heavy { t_heavy } else { t_light };
        paint_dashed_line(horiz, count, x0, y0, x1, y1, cx, cy, thick, scale, color, window);
        return;
    }

    if let Some((left, right, up, down)) = box_arms(ch) {
        paint_box_arms(
            left, right, up, down, x0, y0, x1, y1, cx, cy, t_light, t_heavy, scale, color, window,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_block_element(
    ch: char,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    cw: f32,
    ch_h: f32,
    scale: f32,
    color: Hsla,
    window: &mut Window,
) {
    let mid_x = snap(x0 + cw * 0.5, scale);
    let mid_y = snap(y0 + ch_h * 0.5, scale);

    match ch {
        '\u{2580}' => paint_rect(x0, y0, x1, mid_y, color, window), // ▀ upper half
        '\u{2581}'..='\u{2588}' => {
            // ▁..█ lower 1/8 .. 8/8
            let eighths = (ch as u32 - 0x2580) as f32;
            let top = if eighths >= 8.0 {
                y0
            } else {
                snap(y1 - ch_h * (eighths / 8.0), scale)
            };
            paint_rect(x0, top, x1, y1, color, window);
        }
        '\u{2589}'..='\u{258F}' => {
            // ▉..▏ left 7/8 .. 1/8
            let eighths = (0x2590 - ch as u32) as f32;
            let right = snap(x0 + cw * (eighths / 8.0), scale);
            paint_rect(x0, y0, right, y1, color, window);
        }
        '\u{2590}' => paint_rect(mid_x, y0, x1, y1, color, window), // ▐ right half
        '\u{2591}' => paint_rect(x0, y0, x1, y1, color.opacity(0.25), window), // ░ light shade
        '\u{2592}' => paint_rect(x0, y0, x1, y1, color.opacity(0.50), window), // ▒ medium shade
        '\u{2593}' => paint_rect(x0, y0, x1, y1, color.opacity(0.75), window), // ▓ dark shade
        '\u{2594}' => {
            // ▔ upper 1/8
            let bottom = snap(y0 + ch_h / 8.0, scale).max(y0 + 1.0 / scale);
            paint_rect(x0, y0, x1, bottom, color, window);
        }
        '\u{2595}' => {
            // ▕ right 1/8
            let left = snap(x1 - cw / 8.0, scale).min(x1 - 1.0 / scale);
            paint_rect(left, y0, x1, y1, color, window);
        }
        '\u{2596}'..='\u{259F}' => {
            // Quadrant bitmask: bit0=UL, bit1=UR, bit2=LL, bit3=LR
            let mask: u8 = match ch {
                '\u{2596}' => 0b0100, // ▖ LL
                '\u{2597}' => 0b1000, // ▗ LR
                '\u{2598}' => 0b0001, // ▘ UL
                '\u{2599}' => 0b1101, // ▙ UL+LL+LR
                '\u{259A}' => 0b1001, // ▚ UL+LR
                '\u{259B}' => 0b0111, // ▛ UL+UR+LL
                '\u{259C}' => 0b1011, // ▜ UL+UR+LR
                '\u{259D}' => 0b0010, // ▝ UR
                '\u{259E}' => 0b0110, // ▞ UR+LL
                '\u{259F}' => 0b1110, // ▟ UR+LL+LR
                _ => 0,
            };
            if (mask & 0b0001) != 0 {
                paint_rect(x0, y0, mid_x, mid_y, color, window);
            }
            if (mask & 0b0010) != 0 {
                paint_rect(mid_x, y0, x1, mid_y, color, window);
            }
            if (mask & 0b0100) != 0 {
                paint_rect(x0, mid_y, mid_x, y1, color, window);
            }
            if (mask & 0b1000) != 0 {
                paint_rect(mid_x, mid_y, x1, y1, color, window);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_rounded_corner(
    ch: char,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    cx: f32,
    cy: f32,
    thick: f32,
    color: Hsla,
    window: &mut Window,
) {
    let r = ((x1 - x0).min(y1 - y0) * 0.45).max(1.0);
    let mut b = PathBuilder::stroke(px(thick));
    match ch {
        '\u{256D}' => {
            // ╭ right -> down
            b.move_to(point(px(x1), px(cy)));
            b.line_to(point(px(cx + r), px(cy)));
            b.curve_to(point(px(cx), px(cy + r)), point(px(cx), px(cy)));
            b.line_to(point(px(cx), px(y1)));
        }
        '\u{256E}' => {
            // ╮ left -> down
            b.move_to(point(px(x0), px(cy)));
            b.line_to(point(px(cx - r), px(cy)));
            b.curve_to(point(px(cx), px(cy + r)), point(px(cx), px(cy)));
            b.line_to(point(px(cx), px(y1)));
        }
        '\u{256F}' => {
            // ╯ left -> up
            b.move_to(point(px(x0), px(cy)));
            b.line_to(point(px(cx - r), px(cy)));
            b.curve_to(point(px(cx), px(cy - r)), point(px(cx), px(cy)));
            b.line_to(point(px(cx), px(y0)));
        }
        '\u{2570}' => {
            // ╰ right -> up
            b.move_to(point(px(x1), px(cy)));
            b.line_to(point(px(cx + r), px(cy)));
            b.curve_to(point(px(cx), px(cy - r)), point(px(cx), px(cy)));
            b.line_to(point(px(cx), px(y0)));
        }
        _ => return,
    }
    if let Ok(path) = b.build() {
        window.paint_path(path, color);
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_diagonal(
    ch: char,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    thick: f32,
    color: Hsla,
    window: &mut Window,
) {
    if matches!(ch, '\u{2571}' | '\u{2573}') {
        let mut b = PathBuilder::stroke(px(thick));
        b.move_to(point(px(x0), px(y1)));
        b.line_to(point(px(x1), px(y0)));
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    }
    if matches!(ch, '\u{2572}' | '\u{2573}') {
        let mut b = PathBuilder::stroke(px(thick));
        b.move_to(point(px(x0), px(y0)));
        b.line_to(point(px(x1), px(y1)));
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    }
}

fn dashed_spec(ch: char) -> Option<(bool, usize, bool)> {
    match ch {
        '\u{2504}' => Some((true, 3, false)),  // ┄
        '\u{2505}' => Some((true, 3, true)),   // ┅
        '\u{2506}' => Some((false, 3, false)), // ┆
        '\u{2507}' => Some((false, 3, true)),  // ┇
        '\u{2508}' => Some((true, 4, false)),  // ┈
        '\u{2509}' => Some((true, 4, true)),   // ┉
        '\u{250A}' => Some((false, 4, false)), // ┊
        '\u{250B}' => Some((false, 4, true)),  // ┋
        '\u{254C}' => Some((true, 2, false)),  // ╌
        '\u{254D}' => Some((true, 2, true)),   // ╍
        '\u{254E}' => Some((false, 2, false)), // ╎
        '\u{254F}' => Some((false, 2, true)),  // ╏
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_dashed_line(
    horiz: bool,
    count: usize,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    cx: f32,
    cy: f32,
    thick: f32,
    scale: f32,
    color: Hsla,
    window: &mut Window,
) {
    let half = thick * 0.5;
    if horiz {
        let span = x1 - x0;
        let step = span / count as f32;
        let dash = (step * 0.65).max(1.0 / scale);
        let yt = snap(cy - half, scale);
        let yb = yt + thick;
        for i in 0..count {
            let sx = snap(x0 + i as f32 * step, scale);
            let ex = snap((sx + dash).min(x1), scale);
            paint_rect(sx, yt, ex, yb, color, window);
        }
    } else {
        let span = y1 - y0;
        let step = span / count as f32;
        let dash = (step * 0.65).max(1.0 / scale);
        let xl = snap(cx - half, scale);
        let xr = xl + thick;
        for i in 0..count {
            let sy = snap(y0 + i as f32 * step, scale);
            let ey = snap((sy + dash).min(y1), scale);
            paint_rect(xl, sy, xr, ey, color, window);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_box_arms(
    left: Arm,
    right: Arm,
    up: Arm,
    down: Arm,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    cx: f32,
    cy: f32,
    t_light: f32,
    t_heavy: f32,
    scale: f32,
    color: Hsla,
    window: &mut Window,
) {
    let d_off = snap((t_light * 1.5).max(2.0 / scale), scale);
    let hl = t_light * 0.5;
    let hh = t_heavy * 0.5;

    let v_double = up == Arm::Double || down == Arm::Double;
    let h_double = left == Arm::Double || right == Arm::Double;

    let v_half = if up == Arm::Heavy || down == Arm::Heavy {
        hh
    } else if v_double {
        d_off + hl
    } else {
        hl
    };
    let h_half = if left == Arm::Heavy || right == Arm::Heavy {
        hh
    } else if h_double {
        d_off + hl
    } else {
        hl
    };

    let vx_l = snap(cx - d_off - hl, scale);
    let vx_r = snap(cx + d_off - hl, scale);
    let hy_t = snap(cy - d_off - hl, scale);
    let hy_b = snap(cy + d_off - hl, scale);

    // Helper for single horizontal arm
    let draw_h = |arm: Arm, from_x: f32, to_x: f32, is_left: bool, w: &mut Window| match arm {
        Arm::None => {}
        Arm::Light | Arm::Heavy => {
            let t = if arm == Arm::Heavy { t_heavy } else { t_light };
            let yt = snap(cy - t * 0.5, scale);
            let (sx, ex) = if is_left {
                (from_x, snap(cx + v_half, scale).min(x1))
            } else {
                (snap(cx - v_half, scale).max(x0), to_x)
            };
            paint_rect(sx, yt, ex, yt + t, color, w);
        }
        Arm::Double => {
            // Trim inner/outer lines cleanly at vertical double junctions
            let (top_x, bot_x) = if is_left {
                let top_end = if up == Arm::Double {
                    vx_l + t_light
                } else if v_double {
                    vx_r + t_light
                } else if up.is_some() || down.is_some() {
                    snap(cx + v_half, scale)
                } else {
                    cx
                };
                let bot_end = if down == Arm::Double {
                    vx_l + t_light
                } else if v_double {
                    vx_r + t_light
                } else if up.is_some() || down.is_some() {
                    snap(cx + v_half, scale)
                } else {
                    cx
                };
                (top_end.min(x1), bot_end.min(x1))
            } else {
                let top_start = if up == Arm::Double {
                    vx_r
                } else if v_double {
                    vx_l
                } else if up.is_some() || down.is_some() {
                    snap(cx - v_half, scale)
                } else {
                    cx
                };
                let bot_start = if down == Arm::Double {
                    vx_r
                } else if v_double {
                    vx_l
                } else if up.is_some() || down.is_some() {
                    snap(cx - v_half, scale)
                } else {
                    cx
                };
                (top_start.max(x0), bot_start.max(x0))
            };
            if is_left {
                paint_rect(from_x, hy_t, top_x, hy_t + t_light, color, w);
                paint_rect(from_x, hy_b, bot_x, hy_b + t_light, color, w);
            } else {
                paint_rect(top_x, hy_t, to_x, hy_t + t_light, color, w);
                paint_rect(bot_x, hy_b, to_x, hy_b + t_light, color, w);
            }
        }
    };

    let draw_v = |arm: Arm, from_y: f32, to_y: f32, is_up: bool, w: &mut Window| match arm {
        Arm::None => {}
        Arm::Light | Arm::Heavy => {
            let t = if arm == Arm::Heavy { t_heavy } else { t_light };
            let xl = snap(cx - t * 0.5, scale);
            let (sy, ey) = if is_up {
                (from_y, snap(cy + h_half, scale).min(y1))
            } else {
                (snap(cy - h_half, scale).max(y0), to_y)
            };
            paint_rect(xl, sy, xl + t, ey, color, w);
        }
        Arm::Double => {
            let (left_y, right_y) = if is_up {
                let l_end = if left == Arm::Double {
                    hy_t + t_light
                } else if h_double {
                    hy_b + t_light
                } else if left.is_some() || right.is_some() {
                    snap(cy + h_half, scale)
                } else {
                    cy
                };
                let r_end = if right == Arm::Double {
                    hy_t + t_light
                } else if h_double {
                    hy_b + t_light
                } else if left.is_some() || right.is_some() {
                    snap(cy + h_half, scale)
                } else {
                    cy
                };
                (l_end.min(y1), r_end.min(y1))
            } else {
                let l_start = if left == Arm::Double {
                    hy_b
                } else if h_double {
                    hy_t
                } else if left.is_some() || right.is_some() {
                    snap(cy - h_half, scale)
                } else {
                    cy
                };
                let r_start = if right == Arm::Double {
                    hy_b
                } else if h_double {
                    hy_t
                } else if left.is_some() || right.is_some() {
                    snap(cy - h_half, scale)
                } else {
                    cy
                };
                (l_start.max(y0), r_start.max(y0))
            };
            if is_up {
                paint_rect(vx_l, from_y, vx_l + t_light, left_y, color, w);
                paint_rect(vx_r, from_y, vx_r + t_light, right_y, color, w);
            } else {
                paint_rect(vx_l, left_y, vx_l + t_light, to_y, color, w);
                paint_rect(vx_r, right_y, vx_r + t_light, to_y, color, w);
            }
        }
    };

    draw_h(left, x0, x1, true, window);
    draw_h(right, x0, x1, false, window);
    draw_v(up, y0, y1, true, window);
    draw_v(down, y0, y1, false, window);
}

/// Map standard, heavy, double, and mixed Unicode Box Drawing characters to `(left, right, up, down)` arms.
fn box_arms(ch: char) -> Option<(Arm, Arm, Arm, Arm)> {
    use Arm::{Double as D, Heavy as H, Light as L, None as N};
    let arms = match ch {
        '\u{2500}' => (L, L, N, N), // ─
        '\u{2501}' => (H, H, N, N), // ━
        '\u{2502}' => (N, N, L, L), // │
        '\u{2503}' => (N, N, H, H), // ┃
        '\u{250C}' => (N, L, N, L), // ┌
        '\u{250D}' => (N, H, N, L), // ┍
        '\u{250E}' => (N, L, N, H), // ┎
        '\u{250F}' => (N, H, N, H), // ┏
        '\u{2510}' => (L, N, N, L), // ┐
        '\u{2511}' => (H, N, N, L), // ┑
        '\u{2512}' => (L, N, N, H), // ┒
        '\u{2513}' => (H, N, N, H), // ┓
        '\u{2514}' => (N, L, L, N), // └
        '\u{2515}' => (N, H, L, N), // ┕
        '\u{2516}' => (N, L, H, N), // ┖
        '\u{2517}' => (N, H, H, N), // ┗
        '\u{2518}' => (L, N, L, N), // ┘
        '\u{2519}' => (H, N, L, N), // ┙
        '\u{251A}' => (L, N, H, N), // ┚
        '\u{251B}' => (H, N, H, N), // ┛
        '\u{251C}' => (N, L, L, L), // ├
        '\u{251D}' => (N, H, L, L), // ┝
        '\u{251E}' => (N, L, H, L), // ┞
        '\u{251F}' => (N, L, L, H), // ┟
        '\u{2520}' => (N, L, H, H), // ┠
        '\u{2521}' => (N, H, H, L), // ┡
        '\u{2522}' => (N, H, L, H), // ┢
        '\u{2523}' => (N, H, H, H), // ┣
        '\u{2524}' => (L, N, L, L), // ┤
        '\u{2525}' => (H, N, L, L), // ┥
        '\u{2526}' => (L, N, H, L), // ┦
        '\u{2527}' => (L, N, L, H), // ┧
        '\u{2528}' => (L, N, H, H), // ┨
        '\u{2529}' => (H, N, H, L), // ┩
        '\u{252A}' => (H, N, L, H), // ┪
        '\u{252B}' => (H, N, H, H), // ┫
        '\u{252C}' => (L, L, N, L), // ┬
        '\u{252D}' => (H, L, N, L), // ┭
        '\u{252E}' => (L, H, N, L), // ┮
        '\u{252F}' => (H, H, N, L), // ┯
        '\u{2530}' => (L, L, N, H), // ┰
        '\u{2531}' => (H, L, N, H), // ┱
        '\u{2532}' => (L, H, N, H), // ┲
        '\u{2533}' => (H, H, N, H), // ┳
        '\u{2534}' => (L, L, L, N), // ┴
        '\u{2535}' => (H, L, L, N), // ┵
        '\u{2536}' => (L, H, L, N), // ┶
        '\u{2537}' => (H, H, L, N), // ┷
        '\u{2538}' => (L, L, H, N), // ┸
        '\u{2539}' => (H, L, H, N), // ┹
        '\u{253A}' => (L, H, H, N), // ┺
        '\u{253B}' => (H, H, H, N), // ┻
        '\u{253C}' => (L, L, L, L), // ┼
        '\u{253D}' => (H, L, L, L), // ┽
        '\u{253E}' => (L, H, L, L), // ┾
        '\u{253F}' => (H, H, L, L), // ┿
        '\u{2540}' => (L, L, H, L), // ╀
        '\u{2541}' => (L, L, L, H), // ╁
        '\u{2542}' => (L, L, H, H), // ╂
        '\u{2543}' => (H, L, H, L), // ╃
        '\u{2544}' => (L, H, H, L), // ╄
        '\u{2545}' => (H, L, L, H), // ╅
        '\u{2546}' => (L, H, L, H), // ╆
        '\u{2547}' => (H, H, H, L), // ╇
        '\u{2548}' => (H, H, L, H), // ╈
        '\u{2549}' => (H, L, H, H), // ╉
        '\u{254A}' => (L, H, H, H), // ╊
        '\u{254B}' => (H, H, H, H), // ╋
        '\u{2550}' => (D, D, N, N), // ═
        '\u{2551}' => (N, N, D, D), // ║
        '\u{2552}' => (N, D, N, L), // ╒
        '\u{2553}' => (N, L, N, D), // ╓
        '\u{2554}' => (N, D, N, D), // ╔
        '\u{2555}' => (D, N, N, L), // ╕
        '\u{2556}' => (L, N, N, D), // ╖
        '\u{2557}' => (D, N, N, D), // ╗
        '\u{2558}' => (N, D, L, N), // ╘
        '\u{2559}' => (N, L, D, N), // ╙
        '\u{255A}' => (N, D, D, N), // ╚
        '\u{255B}' => (D, N, L, N), // ╛
        '\u{255C}' => (L, N, D, N), // ╜
        '\u{255D}' => (D, N, D, N), // ╝
        '\u{255E}' => (N, D, L, L), // ╞
        '\u{255F}' => (N, L, D, D), // ╟
        '\u{2560}' => (N, D, D, D), // ╠
        '\u{2561}' => (D, N, L, L), // ╡
        '\u{2562}' => (L, N, D, D), // ╢
        '\u{2563}' => (D, N, D, D), // ╣
        '\u{2564}' => (D, D, N, L), // ╤
        '\u{2565}' => (L, L, N, D), // ╥
        '\u{2566}' => (D, D, N, D), // ╦
        '\u{2567}' => (D, D, L, N), // ╧
        '\u{2568}' => (L, L, D, N), // ╨
        '\u{2569}' => (D, D, D, N), // ╩
        '\u{256A}' => (D, D, L, L), // ╪
        '\u{256B}' => (L, L, D, D), // ╫
        '\u{256C}' => (D, D, D, D), // ╬
        '\u{2574}' => (L, N, N, N), // ╴
        '\u{2575}' => (N, N, L, N), // ╵
        '\u{2576}' => (N, L, N, N), // ╶
        '\u{2577}' => (N, N, N, L), // ╷
        '\u{2578}' => (H, N, N, N), // ╸
        '\u{2579}' => (N, N, H, N), // ╹
        '\u{257A}' => (N, H, N, N), // ╺
        '\u{257B}' => (N, N, N, H), // ╻
        '\u{257C}' => (L, H, N, N), // ╼
        '\u{257D}' => (N, N, L, H), // ╽
        '\u{257E}' => (H, L, N, N), // ╾
        '\u{257F}' => (N, N, H, L), // ╿
        _ => return None,
    };
    Some(arms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_box_drawing_and_block_codepoint_is_handled() {
        for cp in 0x2500u32..=0x259Fu32 {
            let ch = char::from_u32(cp).unwrap();
            assert!(is_gpu_box_char(ch));
            if cp >= 0x2580 {
                continue;
            }
            let handled = matches!(ch, '\u{256D}'..='\u{2573}')
                || dashed_spec(ch).is_some()
                || box_arms(ch).is_some();
            assert!(handled, "unhandled box-drawing codepoint U+{cp:04X} ({ch})");
        }
        assert!(!is_gpu_box_char('A'));
        assert!(!is_gpu_box_char('─' as u32 as u8 as char));
    }
}
