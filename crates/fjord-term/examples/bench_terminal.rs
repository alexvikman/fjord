//! Local zero-credential terminal parsing, snapshot, and scrollback search microbenchmark.
//!
//! Run in release mode:
//!   `cargo run --release -p fjord-term --example bench_terminal`

use std::time::Instant;

use fjord_ssh::SessionSize;
use fjord_term::palette::TerminalPalette;
use fjord_term::{RenderSnapshot, Terminal};

fn main() {
    println!("=== Fjord Terminal Pipeline Microbenchmark (120x80 VT + 160x50 TUI) ===");
    bench_vt_six_categories();
    bench_ansi_throughput();
    bench_dec2026_tui_snapshots();
    bench_scrollback_search();
}

fn measure_vt_throughput(label: &str, stream: &[u8], chunk_size: usize, verify_marker: &str) {
    let mut best_mbs = 0.0f64;
    let mut samples = [0.0f64; 3];
    let palette = TerminalPalette::default();
    for sample in &mut samples {
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(120, 80), false, |_| {});
        let total_bytes = stream.len();
        let t0 = Instant::now();
        for chunk in stream.chunks(chunk_size) {
            handle.feed(chunk);
        }
        let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
        let mbs = (total_bytes as f64 / 1_000_000.0) / elapsed;
        *sample = mbs;
        if mbs > best_mbs {
            best_mbs = mbs;
        }
        // Verify the emulator remained in full sync through the entire stream.
        if !verify_marker.is_empty() {
            let snap = term.snapshot(&palette);
            let mut text = String::with_capacity(snap.cells.len());
            for cell in &snap.cells {
                text.push(cell.ch);
            }
            assert!(
                text.contains(verify_marker),
                "benchmark `{label}` lost sync: missing trailing marker `{verify_marker}`"
            );
        }
        term.close();
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let median = samples[1];
    println!(
        "  {label:<20} median={median:>8.1} MB/s  (best={best_mbs:>8.1} MB/s, {:.1} MB in {} KiB chunks)",
        stream.len() as f64 / 1_000_000.0,
        chunk_size / 1024
    );
}

fn bench_vt_six_categories() {
    println!("0. Headless VT processing throughput (120x80, realistic multi-MB streams, 64 KiB chunks, median of 3 runs):");
    const CHUNK: usize = 64 * 1024;

    // 1. Pure ASCII text lines (16 MB multi-line stream with varied lengths, exceeds L2 cache)
    let mut ascii = Vec::with_capacity(16 * 1024 * 1024 + 256);
    let ascii_lines = [
        "The quick brown fox jumps over the lazy dog 0123456789!@#$%^&*()_+-=[]{}\r\n",
        "2026-12-27T14:00:00Z INFO net::ssh channel=0 window=2097152 bytes=65536 status=ok\r\n",
        "    fn parse_frame(input: &[u8]) -> Result<Frame, Error> { Ok(Frame::new(input)) }\r\n",
        "GET /api/v2/clusters/eu-north-1/nodes?limit=250 HTTP/1.1 200 18432 4.2ms\r\n",
    ];
    let mut li = 0usize;
    while ascii.len() < 16 * 1024 * 1024 {
        ascii.extend_from_slice(ascii_lines[li % ascii_lines.len()].as_bytes());
        li += 1;
    }
    ascii.extend_from_slice(b"SYNC_ASCII_OK\r\n");
    measure_vt_throughput("ASCII", &ascii, CHUNK, "SYNC_ASCII_OK");

    // 2. Repeated multilingual Unicode (16 MB multi-byte UTF-8 stream, exceeds L2 cache)
    let mut unicode = Vec::with_capacity(16 * 1024 * 1024 + 256);
    let unicode_lines = [
        "ÅÄÖ Привет 世界 日本語 한국어 café naïve résumé — 🚀✨\r\n",
        "Göteborg Malmö Zürich München 東京 大阪 서울 Київ Москва — ✓⚡\r\n",
        "Δημοκρατία Ελληνικά العربية עברית हिन्दी ไทย Tiếng Việt — 🔥🎯\r\n",
    ];
    li = 0;
    while unicode.len() < 16 * 1024 * 1024 {
        unicode.extend_from_slice(unicode_lines[li % unicode_lines.len()].as_bytes());
        li += 1;
    }
    unicode.extend_from_slice(b"SYNC_UNICODE_OK\r\n");
    measure_vt_throughput("Unicode", &unicode, CHUNK, "SYNC_UNICODE_OK");

    // 3. Unique Unicode (8 MB broad BMP + CJK + Hangul + Emoji sweep)
    let mut unique_u = String::with_capacity(8 * 1024 * 1024 + 256);
    while unique_u.len() < 8 * 1024 * 1024 {
        let mut col = 0usize;
        for cp in (0x00A1u32..0xD7FF).chain(0x1F300u32..0x1FAFF) {
            if let Some(ch) = char::from_u32(cp)
                && !ch.is_control()
            {
                unique_u.push(ch);
                col += 1;
                if col.is_multiple_of(80) {
                    unique_u.push_str("\r\n");
                }
                if unique_u.len() >= 8 * 1024 * 1024 {
                    break;
                }
            }
        }
    }
    unique_u.push_str("\r\nSYNC_UNIQUE_OK\r\n");
    measure_vt_throughput("Unique Unicode", unique_u.as_bytes(), CHUNK, "SYNC_UNIQUE_OK");

    // 4. Heavy CSI (16 MB mixed truecolor SGR + 256-color + cursor moves + erases)
    let mut csi = Vec::with_capacity(16 * 1024 * 1024 + 256);
    let mut frame = 0u32;
    while csi.len() < 16 * 1024 * 1024 {
        for r in 1..=80u32 {
            let line = format!(
                "\x1b[{r};1H\x1b[38;2;{};{};220m\x1b[48;2;20;24;32m\x1b[1mROW {r:02} F{frame:04}\x1b[0m \x1b[38;5;{}mOK\x1b[0m\x1b[K",
                (r * 3 + frame) % 255,
                (r * 7 + frame * 2) % 255,
                (r + frame) % 230 + 16
            );
            csi.extend_from_slice(line.as_bytes());
        }
        frame += 1;
    }
    csi.extend_from_slice(b"\x1b[80;1H\x1b[0mSYNC_CSI_OK");
    measure_vt_throughput("CSI", &csi, CHUNK, "SYNC_CSI_OK");

    // 5. Inline graphics (16 MB stream of distinct 128x128 RGBA APC G images across chunk boundaries)
    let mut img_stream = Vec::with_capacity(16 * 1024 * 1024 + 256);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut img_id = 1u32;
    while img_stream.len() < 16 * 1024 * 1024 {
        let ch = alphabet[(img_id as usize * 7) % alphabet.len()];
        let b64_row = vec![ch; 4096];
        let header = format!("\x1b_Gi={},a=t,f=32,s=128,v=128,q=2,m=1;", (img_id % 16) + 1);
        img_stream.extend_from_slice(header.as_bytes());
        img_stream.extend_from_slice(&b64_row);
        img_stream.extend_from_slice(b"\x1b\\");
        for _ in 0..20 {
            img_stream.extend_from_slice(b"\x1b_Gm=1;");
            img_stream.extend_from_slice(&b64_row);
            img_stream.extend_from_slice(b"\x1b\\");
        }
        img_stream.extend_from_slice(b"\x1b_Gm=0;");
        // End with `A==` (zero low padding bits) so every image is valid canonical RFC 4648 Base64.
        img_stream.extend_from_slice(&b64_row[..1365]);
        img_stream.extend_from_slice(b"A==\x1b\\");
        img_id += 1;
    }
    img_stream.extend_from_slice(b"SYNC_IMG_OK\r\n");
    measure_vt_throughput("Images (APC G)", &img_stream, CHUNK, "SYNC_IMG_OK");

    // 6. Long escape codes (32 MB mixed stream exceeding L2 cache: oversized OSC titles, unknown
    //    OSCs, ignored APC/DCS strings, and long CSI parameter lists crossing 64 KiB chunk boundaries)
    let mut long_esc = Vec::with_capacity(32 * 1024 * 1024 + 256);
    let payload_osc_a = vec![b'X'; 12 * 1024];
    let payload_osc_b = vec![b'Y'; 16 * 1024];
    let payload_apc = vec![b'Z'; 14 * 1024];
    let payload_dcs = vec![b'D'; 10 * 1024];
    let long_csi_params = "0;".repeat(1024);
    while long_esc.len() < 32 * 1024 * 1024 {
        // Long OSC 0 title (BEL terminated)
        long_esc.extend_from_slice(b"\x1b]0;");
        long_esc.extend_from_slice(&payload_osc_a);
        long_esc.push(0x07);
        // Long unknown OSC (ST terminated)
        long_esc.extend_from_slice(b"\x1b]9999;");
        long_esc.extend_from_slice(&payload_osc_b);
        long_esc.extend_from_slice(b"\x1b\\");
        // Long ignored APC (non-G, ST terminated)
        long_esc.extend_from_slice(b"\x1b_X");
        long_esc.extend_from_slice(&payload_apc);
        long_esc.extend_from_slice(b"\x1b\\");
        // Long ignored DCS (ST terminated)
        long_esc.extend_from_slice(b"\x1bP1;2;3");
        long_esc.extend_from_slice(&payload_dcs);
        long_esc.extend_from_slice(b"\x1b\\");
        // Long CSI parameter sequence
        long_esc.extend_from_slice(b"\x1b[");
        long_esc.extend_from_slice(long_csi_params.as_bytes());
        long_esc.push(b'm');
    }
    long_esc.extend_from_slice(b"\x1b[0mSYNC_LONG_ESC_OK\r\n");
    measure_vt_throughput("Long escape codes", &long_esc, CHUNK, "SYNC_LONG_ESC_OK");
}

fn bench_ansi_throughput() {
    let (term, handle) = Terminal::spawn_headless(SessionSize::new(140, 44), false, |_| {});
    let mut chunk = Vec::with_capacity(8192);
    for i in 0..64u32 {
        let line = format!(
            "\x1b[38;2;96;196;255m2026-12-27T12:00:{:02}Z\x1b[0m \x1b[1;32mINFO\x1b[0m \
             worker={i} payload=\"high-throughput ANSI + UTF-8 åäö benchmark\" ok=true\r\n",
            i % 60
        );
        chunk.extend_from_slice(line.as_bytes());
    }
    let iters = 2_048usize;
    let total_bytes = iters * chunk.len();
    let t0 = Instant::now();
    for _ in 0..iters {
        handle.feed(&chunk);
    }
    let elapsed = t0.elapsed().as_secs_f64().max(0.0001);
    let mibs = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed;
    println!(
        "1. ANSI + UTF-8 stream parse ({:.1} MiB): {:.1} MiB/s ({:.1} us/chunk)",
        total_bytes as f64 / (1024.0 * 1024.0),
        mibs,
        (elapsed * 1_000_000.0) / iters as f64
    );
    term.close();
}

fn bench_dec2026_tui_snapshots() {
    let palette = TerminalPalette::default();
    let (term, handle) = Terminal::spawn_headless(SessionSize::new(160, 50), false, |_| {});
    let mut snap = RenderSnapshot::default();
    handle.feed(b"\x1b[?1049h");

    let frames = 120u32;
    let mut buf = Vec::with_capacity(8192);
    let mut snap_us = Vec::with_capacity(frames as usize);
    let t0 = Instant::now();
    for f in 0..frames {
        buf.clear();
        buf.extend_from_slice(b"\x1b[?2026h\x1b[H");
        for r in 0..50u32 {
            let line = format!(
                "\x1b[38;2;{};{};210m[{f:03}:{r:02}] cpu=18.2% rss=51.4MiB tx=42.1MiB/s rx=18.9MiB/s\x1b[K\r\n",
                (f * 5 + r * 3) % 255,
                (r * 7) % 255
            );
            buf.extend_from_slice(line.as_bytes());
        }
        buf.extend_from_slice(b"\x1b[?2026l");
        handle.feed(&buf);

        let ts = Instant::now();
        term.snapshot_into(&palette, &mut snap);
        snap_us.push(ts.elapsed().as_micros() as u64);
    }
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    snap_us.sort_unstable();
    let p50 = snap_us[snap_us.len() / 2];
    let p95 = snap_us[((snap_us.len() - 1) * 95) / 100];
    let max = *snap_us.last().unwrap_or(&0);
    println!(
        "2. DEC 2026 alt-screen TUI (160x50, {frames} frames): total={total_ms:.1}ms | snapshot p50={p50}us p95={p95}us max={max}us"
    );
    term.close();
}

fn bench_scrollback_search() {
    let (term, handle) = Terminal::spawn_headless(SessionSize::new(120, 40), false, |_| {});
    let mut block = String::with_capacity(64 * 1024);
    for i in 0..10_000u32 {
        if i % 500 == 0 {
            block.push_str(&format!("line {i:05} NEEDLE_MATCH_TOKEN status=200\r\n"));
        } else {
            block.push_str(&format!("line {i:05} ordinary log output payload\r\n"));
        }
    }
    handle.feed(block.as_bytes());

    let t0 = Instant::now();
    let plain = term.search("NEEDLE_MATCH_TOKEN", true, false).unwrap();
    let plain_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    let rx = term.search(r"NEEDLE_[A-Z]+_TOKEN", true, true).unwrap();
    let rx_us = t1.elapsed().as_micros();

    println!(
        "3. Scrollback search (10k lines): plain={}us ({} hits) | regex={}us ({} hits)",
        plain_us,
        plain.len(),
        rx_us,
        rx.len()
    );
    term.close();
}
