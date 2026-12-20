#!/usr/bin/env python3
"""Generate multi-resolution Fjord.ico (16, 32, 48, 256px PNG-in-ICO) for Windows installers."""

import math
import os
import struct
import sys
import zlib


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def smoothstep(e0: float, e1: float, x: float) -> float:
    t = clamp((x - e0) / (e1 - e0))
    return t * t * (3.0 - 2.0 * t)


def dist_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    c1 = vx * wx + vy * wy
    if c1 <= 0.0:
        return math.hypot(px - ax, py - ay)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - bx, py - by)
    b = c1 / c2
    return math.hypot(px - (ax + b * vx), py - (ay + b * vy))


def render_png(size: int) -> bytes:
    scale = size / 1024.0
    buf = bytearray(size * size * 4)
    half = 512.0
    pad = 86.0
    r_box = 512.0 - pad
    corner = 186.0

    for y in range(size):
        sy = (y + 0.5) / scale
        dy = abs(sy - half)
        row_off = y * size * 4
        for x in range(size):
            sx = (x + 0.5) / scale
            dx = abs(sx - half)
            qx = max(dx - (r_box - corner), 0.0)
            qy = max(dy - (r_box - corner), 0.0)
            sd = math.hypot(qx, qy) - corner
            aa = max(1.5, 1.2 / scale)
            if sd > aa:
                continue
            alpha = clamp(0.5 - sd / aa)

            ty = (sy - pad) / (1024.0 - 2.0 * pad)
            br = 11.0 + 10.0 * (1.0 - clamp(ty))
            bg = 15.0 + 14.0 * (1.0 - clamp(ty))
            bb = 22.0 + 20.0 * (1.0 - clamp(ty))

            gx = (sx - 320.0) / 460.0
            gy = (sy - 290.0) / 460.0
            glow = max(0.0, 1.0 - math.hypot(gx, gy)) ** 2.2
            br += 10.0 * glow
            bg += 42.0 * glow
            bb += 68.0 * glow

            rim = smoothstep(-8.0, -2.0, sd) * (1.0 - smoothstep(-2.0, 1.0, sd))
            br += 58.0 * rim
            bg += 72.0 * rim
            bb += 92.0 * rim

            # Stylized terminal chevron `>` in crisp Nordic cyan (#58c4dc)
            d1 = dist_seg(sx, sy, 290.0, 360.0, 485.0, 512.0)
            d2 = dist_seg(sx, sy, 485.0, 512.0, 290.0, 664.0)
            chev_d = min(d1, d2) - 40.0
            chev = smoothstep(aa * 1.5, -aa * 1.5, chev_d)
            if chev > 0.0:
                br = br * (1.0 - chev) + 88.0 * chev
                bg = bg * (1.0 - chev) + 196.0 * chev
                bb = bb * (1.0 - chev) + 220.0 * chev

            # Crisp yellow terminal cursor bar `_` (#facc15)
            cur_d = dist_seg(sx, sy, 545.0, 650.0, 720.0, 650.0) - 38.0
            cur = smoothstep(aa * 1.5, -aa * 1.5, cur_d)
            if cur > 0.0:
                br = br * (1.0 - cur) + 250.0 * cur
                bg = bg * (1.0 - cur) + 204.0 * cur
                bb = bb * (1.0 - cur) + 21.0 * cur

            idx = row_off + x * 4
            buf[idx] = int(clamp(br / 255.0) * 255.0)
            buf[idx + 1] = int(clamp(bg / 255.0) * 255.0)
            buf[idx + 2] = int(clamp(bb / 255.0) * 255.0)
            buf[idx + 3] = int(alpha * 255.0)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    raw_rows = bytearray()
    stride = size * 4
    for y in range(size):
        raw_rows.append(0)
        raw_rows.extend(buf[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6))
        + chunk(b"IEND", b"")
    )


def main() -> None:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <output.ico>", file=sys.stderr)
        sys.exit(2)
    out_path = sys.argv[1]
    sizes = [16, 32, 48, 256]
    frames = [(sz, render_png(sz)) for sz in sizes]

    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    payload = bytearray()
    for sz, png_bytes in frames:
        dim = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), offset))
        payload.extend(png_bytes)
        offset += len(png_bytes)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(header)
        f.write(entries)
        f.write(payload)


if __name__ == "__main__":
    main()
