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

fn measure_vt_throughput(label: &str, payload: &[u8], min_bytes: usize) {
    let mut best_mibs = 0.0f64;
    let mut samples = [0.0f64; 3];
    for sample in &mut samples {
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(120, 80), false, |_| {});
        let reps = min_bytes.div_ceil(payload.len().max(1)).max(1);
        let total_bytes = reps * payload.len();
        let t0 = Instant::now();
        for _ in 0..reps {
            handle.feed(payload);
        }
        let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
        let mibs = (total_bytes as f64 / 1_000_000.0) / elapsed;
        *sample = mibs;
        if mibs > best_mibs {
            best_mibs = mibs;
        }
        term.close();
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let median = samples[1];
    println!("  {label:<20} median={median:>8.1} MB/s  (best={best_mibs:>8.1} MB/s)");
}

fn bench_vt_six_categories() {
    println!("0. Headless VT processing throughput (120x80, median of 3 runs):");

    // 1. Pure ASCII text lines
    let ascii = "The quick brown fox jumps over the lazy dog 0123456789!@#$%^&*()_+-=[]{}\r\n"
        .repeat(128)
        .into_bytes();
    measure_vt_throughput("ASCII", &ascii, 64 * 1024 * 1024);

    // 2. Repeated Unicode (multi-byte UTF-8)
    let unicode = "ÅÄÖ Привет 世界 日本語 한국어 café naïve résumé — 🚀✨\r\n"
        .repeat(128)
        .into_bytes();
    measure_vt_throughput("Unicode", &unicode, 32 * 1024 * 1024);

    // 3. Unique Unicode (broad BMP + SMP codepoint sweep)
    let mut unique_u = String::with_capacity(64 * 1024);
    for cp in 0x00A1u32..0x2FFF {
        if let Some(ch) = char::from_u32(cp)
            && !ch.is_control()
        {
            unique_u.push(ch);
            if unique_u.len().is_multiple_of(120) {
                unique_u.push_str("\r\n");
            }
        }
    }
    measure_vt_throughput("Unique Unicode", unique_u.as_bytes(), 16 * 1024 * 1024);

    // 4. Heavy CSI (SGR truecolor + cursor moves + erases)
    let mut csi = Vec::with_capacity(16 * 1024);
    for r in 1..=80u32 {
        let line = format!(
            "\x1b[{r};1H\x1b[38;2;{};{};220m\x1b[48;2;20;24;32m\x1b[1mROW {r:02}\x1b[0m \x1b[K",
            (r * 3) % 255,
            (r * 7) % 255
        );
        csi.extend_from_slice(line.as_bytes());
    }
    measure_vt_throughput("CSI", &csi, 32 * 1024 * 1024);

    // 5. Inline graphics (valid chunked 128x128 RGBA = 65,536 raw / 87,384 base64 bytes)
    let mut img_payload = Vec::with_capacity(90 * 1024);
    let b64_row = "A".repeat(4096);
    img_payload.extend_from_slice(b"\x1b_Gi=1,a=t,f=32,s=128,v=128,q=2,m=1;");
    img_payload.extend_from_slice(b64_row.as_bytes());
    img_payload.extend_from_slice(b"\x1b\\");
    for _ in 0..20 {
        img_payload.extend_from_slice(b"\x1b_Gm=1;");
        img_payload.extend_from_slice(b64_row.as_bytes());
        img_payload.extend_from_slice(b"\x1b\\");
    }
    let tail = format!("{}==", "A".repeat(1366));
    img_payload.extend_from_slice(b"\x1b_Gm=0;");
    img_payload.extend_from_slice(tail.as_bytes());
    img_payload.extend_from_slice(b"\x1b\\");
    measure_vt_throughput("Images (APC G)", &img_payload, 32 * 1024 * 1024);

    // 6. Long escape codes (long OSC / DCS / APC sequences)
    let mut long_esc = Vec::with_capacity(64 * 1024);
    long_esc.extend_from_slice(b"\x1b]0;");
    long_esc.resize(long_esc.len() + 32 * 1024, b'X');
    long_esc.push(0x07);
    measure_vt_throughput("Long escape codes", &long_esc, 64 * 1024 * 1024);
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
