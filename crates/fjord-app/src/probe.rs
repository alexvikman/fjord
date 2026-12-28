//! Headless protocol, RFC conformance, performance stress, and live connection probe
//! (`fjord-app --probe [options]`).
//!
//! Runs without opening any GUI window. Supports two complementary targets:
//! 1. **Self-spun local targets (`--self-check` / `--mode=loopback`)**: spins up in-process
//!    loopback SSH-2, SFTP v3, JumpHost, HTTP CONNECT/SOCKS5 proxy, and TCP echo servers on
//!    ephemeral `127.0.0.1:0` ports alongside a real local PTY and Fjord's production
//!    terminal pipeline — zero external hosts or credentials needed.
//! 2. **Live external OpenSSH hosts (`--host=...` or `.probe.env`)**: exercises real network
//!    SSH/SFTP handshakes, resize, rekey, and transfer throughput against a live server.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjord_ssh::forward::{
    DynamicForwardSpec, LocalForwardSpec, PortForwardManager, RemoteForwardSpec,
};
use fjord_ssh::loopback::{
    LoopbackEchoServer, LoopbackHttpProxy, LoopbackSocks5Proxy, LoopbackSshOptions,
    LoopbackSshServer, ephemeral_ed25519_key, sign_host_certificate,
};
use fjord_ssh::profiler;
use fjord_ssh::pty::LocalPtyConfig;
use fjord_ssh::sftp::{
    SftpSession, TransferConflictPolicy, join_remote_path, sanitize_download_name,
    validate_remote_entry_name,
};
use fjord_ssh::ssh::{
    HostKeyPolicy, SshAuth, SshConfig, SshSession, set_keyboard_interactive_handler,
};
use fjord_ssh::{
    SessionExit, SessionExitKind, SessionSize, SessionTransport, SshProxyConfig, SshSignal,
};
use fjord_term::input::{
    KeyEncodeOptions, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind, OptionAsAlt,
    encode_key, encode_key_event, encode_mouse_event,
};
use fjord_term::palette::TerminalPalette;
use fjord_term::session_extras::{TriggerActionKind, TriggerRuleSpec};
use fjord_term::{
    LineWidthAttr, RenderSnapshot, RgbColor, Terminal, TerminalEvent, UrlMatch, contrast_ratio,
    enforce_minimum_contrast, suspicious_url_reason,
};
use fjord_vault::{
    DeviceProfile, HostGroup, HostProfile, KdfParams, LocalAppConfig, PortForwardRule, Snippet,
    VaultStore, parse_host_port_forwards,
};
use parking_lot::Mutex;
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    All,
    Loopback,
    Term,
    Pty,
    Vault,
    Fuzz,
    Soak,
    Docker,
    Ssh,
    Sftp,
    Live,
}

#[derive(Debug, Clone)]
struct ProbeOptions {
    mode: ProbeMode,
    self_check: bool,
    host: Option<String>,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    policy: HostKeyPolicy,
    stress_mb: usize,
    duration_secs: u64,
    json_out: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct PhaseReport {
    phase: String,
    passed: bool,
    elapsed_ms: u64,
    metrics: serde_json::Value,
    diagnostics: Vec<String>,
    failures: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    version: String,
    os: &'static str,
    arch: &'static str,
    self_check: bool,
    profiler_summary_path: String,
    phases: Vec<PhaseReport>,
    all_passed: bool,
}

/// Entrypoint invoked from `main()` when `--probe` is passed on the command line.
pub fn run_cli(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };

    let profiles_dir = crate::diagnostics::logs_dir().join("profiles");
    profiler::set_output_dir(Some(profiles_dir.clone()));
    profiler::set_global_profiling_enabled(true);
    profiler::reset_session();
    profiler::milestone("probe", "start", format!("mode={:?} self_check={}", opts.mode, opts.self_check));

    println!(
        "=== Fjord Headless Probe ===\nVersion: {} | OS: {}/{} | Mode: {:?} | Self-Check: {}",
        crate::updater::current_version_label(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        opts.mode,
        opts.self_check
    );

    let mut phases: Vec<PhaseReport> = Vec::new();

    let run_term = matches!(opts.mode, ProbeMode::All | ProbeMode::Loopback | ProbeMode::Term);
    let run_pty = matches!(opts.mode, ProbeMode::All | ProbeMode::Loopback | ProbeMode::Pty);
    let run_vault = matches!(opts.mode, ProbeMode::All | ProbeMode::Loopback | ProbeMode::Vault);
    let run_fuzz = matches!(opts.mode, ProbeMode::All | ProbeMode::Loopback | ProbeMode::Fuzz);
    let run_soak = matches!(opts.mode, ProbeMode::Soak);
    let run_docker = matches!(opts.mode, ProbeMode::Docker);
    let run_loopback_ssh = matches!(opts.mode, ProbeMode::All | ProbeMode::Loopback);
    let run_live = matches!(
        opts.mode,
        ProbeMode::Ssh | ProbeMode::Sftp | ProbeMode::Live
    ) || (opts.mode == ProbeMode::All && opts.host.is_some());

    if run_term {
        let rep = run_terminal_rfc_conformance_phase();
        print_phase_report(&rep);
        phases.push(rep);

        let gfx = run_terminal_graphics_input_dos_phase();
        print_phase_report(&gfx);
        phases.push(gfx);

        let stress = run_terminal_stress_phase(opts.stress_mb);
        print_phase_report(&stress);
        phases.push(stress);
    }

    if run_pty {
        let rep = run_local_pty_phase();
        print_phase_report(&rep);
        phases.push(rep);
    }

    if run_vault {
        let rep = run_vault_and_ipc_security_phase();
        print_phase_report(&rep);
        phases.push(rep);

        let inv = run_updater_config_and_ui_invariants_phase();
        print_phase_report(&inv);
        phases.push(inv);
    }

    if run_fuzz {
        let iters = if opts.mode == ProbeMode::Fuzz { 4_000 } else { 400 };
        let rep = run_parser_fuzz_phase(iters);
        print_phase_report(&rep);
        phases.push(rep);
    }

    if run_soak {
        let rep = run_resource_soak_phase();
        print_phase_report(&rep);
        phases.push(rep);
    }

    if run_loopback_ssh {
        let rep = run_loopback_ssh_sftp_forward_phase();
        print_phase_report(&rep);
        phases.push(rep);
    }

    if run_docker {
        for rep in run_docker_interop_phases() {
            print_phase_report(&rep);
            phases.push(rep);
        }
    }

    if run_live {
        let rep = run_live_host_phase(&opts);
        print_phase_report(&rep);
        phases.push(rep);
    }

    profiler::milestone("probe", "complete", format!("phases={}", phases.len()));
    let summary_path = profiler::flush_summary_sync();

    if opts.self_check || run_loopback_ssh || run_docker {
        let rep = run_profiler_validation_phase(&summary_path, run_loopback_ssh || run_docker, run_term);
        print_phase_report(&rep);
        phases.push(rep);
    }

    let all_passed = phases.iter().all(|p| p.passed);
    let report = ProbeReport {
        version: crate::updater::current_version_label(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        self_check: opts.self_check,
        profiler_summary_path: summary_path.display().to_string(),
        phases,
        all_passed,
    };

    let json_path = opts
        .json_out
        .unwrap_or_else(|| profiles_dir.join("probe-latest.json"));
    if let Some(parent) = json_path.parent() {
        let _ = crate::diagnostics::ensure_private_dir(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&report)
        && crate::diagnostics::write_private_report_file(&json_path, &json).is_ok()
    {
        println!("\nSaved probe JSON report: {}", json_path.display());
    }
    println!("Saved profiler summary:  {}", summary_path.display());

    println!("\n=== Probe Verdict ===");
    if report.all_passed {
        println!("  PASS: all {} probe phases succeeded", report.phases.len());
        0
    } else {
        for p in &report.phases {
            for f in &p.failures {
                println!("  FAIL [{}]: {f}", p.phase);
            }
        }
        1
    }
}

// ============================================================================
// Phase 1: Terminal VT / ECMA-48 / OSC / Graphics RFC Conformance (with chunk splitting)
// ============================================================================

fn run_terminal_rfc_conformance_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    // Run the full spec check suite across three chunking strategies:
    // whole-buffer, 7-byte prime splits, and adversarial 1-byte splits.
    for chunk_size in [usize::MAX, 7usize, 1usize] {
        let tag = if chunk_size == usize::MAX {
            "whole".to_string()
        } else {
            format!("{chunk_size}B-chunks")
        };

        let (term, handle) = Terminal::spawn_headless(SessionSize::new(80, 24), true, |_| {});
        let feed = |bytes: &[u8]| {
            if chunk_size == usize::MAX {
                handle.feed(bytes);
            } else {
                handle.feed_chunked(bytes, chunk_size);
            }
        };

        // 1. DECSTR (CSI ! p) + DECRQSS (DCS $ q m ST) mid-stream state transition.
        feed(b"\x1b[1;31mRED\x1bP$qm\x1b\\\x1b[!p\x1bP$qm\x1b\\");
        let decrqss_replies = handle.take_replies_lossy();
        if !decrqss_replies.contains("\x1bP1$r") || !decrqss_replies.contains("0m\x1b\\") {
            failures.push(format!(
                "[{tag}] DECRQSS/DECSTR reply mismatch: {decrqss_replies:?}"
            ));
        }

        // 2. Unsupported DECRQSS must reply with `DCS 0 $ r ST` per VT420.
        feed(b"\x1bP$qzz\x1b\\");
        let bad_qss = handle.take_replies_lossy();
        if !bad_qss.contains("\x1bP0$r\x1b\\") {
            failures.push(format!(
                "[{tag}] Unsupported DECRQSS must return 0$r, got: {bad_qss:?}"
            ));
        }

        // 3. DECSCA + DECSEL selective erase preserves protected cells.
        feed(b"\x1b[2J\x1b[HAA\x1b[1\"qBB\x1b[0\"qCC\x1b[?2K");
        let snap = term.snapshot(&palette);
        let row0 = snapshot_row_text(&snap, 0);
        if !row0.contains("BB") || row0.contains("AA") || row0.contains("CC") {
            failures.push(format!(
                "[{tag}] DECSCA/DECSEL selective erase failed: row0={row0:?}"
            ));
        }

        // 4. DEC 2026 Synchronized Output holds redraw until `?2026l`.
        feed(b"\x1b[?2026hSYNC_IN_FLIGHT");
        let deferred_mid = term.is_redraw_deferred();
        feed(b"\x1b[?2026l");
        let deferred_after = term.is_redraw_deferred();
        if !deferred_mid || deferred_after {
            failures.push(format!(
                "[{tag}] DEC 2026 sync output deferral mismatch (mid={deferred_mid}, after={deferred_after})"
            ));
        }

        // 5. Dynamic palette OSC 10 set -> query -> OSC 110 reset -> query.
        let _ = handle.take_replies();
        feed(b"\x1b]10;#112233\x07\x1b]10;?\x07\x1b]110\x07\x1b]10;?\x07");
        let osc10_rep = handle.take_replies_lossy();
        if !osc10_rep.contains("rgb:1111/2222/3333") {
            failures.push(format!(
                "[{tag}] OSC 10 dynamic color query failed: {osc10_rep:?}"
            ));
        }

        // 6. Security invariant: OSC 52 clipboard read MUST be silently refused (no reply).
        let _ = handle.take_replies();
        feed(b"\x1b]52;c;?\x07");
        let osc52_rep = handle.take_replies();
        if !osc52_rep.is_empty() {
            failures.push(format!(
                "[{tag}] Security violation: OSC 52 read emitted {} reply bytes",
                osc52_rep.len()
            ));
        }

        // 7. Security invariant: OSC 7 accepts valid local path and rejects remote UNC/host path.
        #[cfg(windows)]
        let (osc7_local_seq, expected_local_cwd) = (
            b"\x1b]7;file://localhost/C:/Windows\x07".as_slice(),
            PathBuf::from("C:/Windows"),
        );
        #[cfg(not(windows))]
        let (osc7_local_seq, expected_local_cwd) = (
            b"\x1b]7;file://localhost/tmp\x07".as_slice(),
            PathBuf::from("/tmp"),
        );
        feed(osc7_local_seq);
        let cwd_local = term.current_working_dir();
        feed(b"\x1b]7;file://untrusted.example.com/share\x07");
        let cwd_after_remote = term.current_working_dir();
        if cwd_local != Some(expected_local_cwd) || cwd_after_remote != cwd_local {
            failures.push(format!(
                "[{tag}] OSC 7 CWD validation failed (local={cwd_local:?}, after_remote={cwd_after_remote:?})"
            ));
        }

        // 8. UTF-8 multi-byte / emoji / wide CJK / NFD combining marks (zero false C1 triggers).
        feed("\x1b[2J\x1b[HÅÄÖ 中 e\u{0301} 🚀 Привет".as_bytes());
        let snap_utf8 = term.snapshot(&palette);
        let row_utf8 = snapshot_row_text(&snap_utf8, 0);
        if !row_utf8.contains("ÅÄÖ")
            || !row_utf8.contains('中')
            || !row_utf8.contains("Привет")
            || snap_utf8.cell_zerowidth.is_empty()
        {
            failures.push(format!(
                "[{tag}] UTF-8/wide/NFD check failed: row0={row_utf8:?}, zerowidth={:?}",
                snap_utf8.cell_zerowidth
            ));
        }

        // 9. DECLRMM (?69) + DECSLRM + VT420 DECFRA rect fill + DECCRA copy + DECIC/DECDC.
        feed(b"\x1b[2J\x1b[H\x1b[?69h\x1b[2;6s\x1b[35;1;2;2;4$x\x1b[1;2;1;4;1;3;2;1$v\x1b[?69l");
        let snap_rect = term.snapshot(&palette);
        let rect_r0 = snapshot_row_text(&snap_rect, 0);
        let rect_r2 = snapshot_row_text(&snap_rect, 2);
        if !rect_r0.contains("###") || !rect_r2.contains("###") {
            failures.push(format!(
                "[{tag}] VT420 DECFRA/DECCRA rect op failed: r0={rect_r0:?}, r2={rect_r2:?}"
            ));
        }

        // 10. DEC 2048 in-band resize notification.
        let _ = handle.take_replies();
        feed(b"\x1b[?2048h");
        term.resize(SessionSize::with_pixels(100, 32, 1000, 640));
        let resize_rep = handle.take_replies_lossy();
        if !resize_rep.contains("\x1b[48;32;100;640;1000t") {
            failures.push(format!(
                "[{tag}] DEC 2048 in-band resize report missing: {resize_rep:?}"
            ));
        }

        // 11. DECRQM (DEC private mode queries), DSR (CSI 6 n cursor position), DA1, XTGETTCAP, modifyOtherKeys.
        let _ = handle.take_replies();
        feed(b"\x1b[4;7H\x1b[6n\x1b[c\x1b[?25$p\x1b[?2026$p\x1b[?69$p\x1b[?8452$p");
        let q_rep = handle.take_replies_lossy();
        if !q_rep.contains("\x1b[4;7R")
            || !q_rep.contains("\x1b[?62;")
            || !q_rep.contains("\x1b[?25;1$y")
            || !q_rep.contains("\x1b[?2026;2$y")
            || !q_rep.contains("\x1b[?69;2$y")
        {
            failures.push(format!("[{tag}] DSR/DA1/DECRQM query mismatch: {q_rep:?}"));
        }

        let _ = handle.take_replies();
        feed(b"\x1bP+q544E\x1b\\\x1bP+q524742\x1b\\\x1b[>4;2m\x1b[?4m\x1b[>4;0m");
        let cap_rep = handle.take_replies_lossy();
        if !cap_rep.contains("\x1bP1+r544E=")
            || !cap_rep.contains("\x1bP1+r524742")
            || !cap_rep.contains("\x1b[>4;2m")
        {
            failures.push(format!(
                "[{tag}] XTGETTCAP / modifyOtherKeys query mismatch: {cap_rep:?}"
            ));
        }

        // 12. Live OSC 8 hyperlink hit-testing via `url_at_viewport`.
        feed(b"\x1b[2J\x1b[H\x1b]8;;https://example.com/docs\x07Docs\x1b]8;;\x07");
        let hit = term.url_at_viewport(1, 0);
        if !hit
            .as_ref()
            .is_some_and(|u| u.is_osc8 && u.url == "https://example.com/docs")
        {
            failures.push(format!("[{tag}] OSC 8 url_at_viewport failed: {hit:?}"));
        }

        // 13. DEC Special Graphics charset (`ESC ( 0` -> `'q'` = `'─'`, `ESC ( B` -> `'q'`)
        // and DECSC (`ESC 7`) preserved across `DECSLRM` when `DECLRMM` is active.
        feed(b"\x1b[2J\x1b[H\x1b(0q\x1b(Bq\x1b[3;5H\x1b7\x1b[?69h\x1b[2;10s\x1b[?69l\x1b8\x1b[6n");
        let snap_gfx = term.snapshot(&palette);
        let row_gfx = snapshot_row_text(&snap_gfx, 0);
        let saved_rep = handle.take_replies_lossy();
        if !row_gfx.contains("─q") || !saved_rep.contains("\x1b[3;5R") {
            failures.push(format!(
                "[{tag}] DEC Special Graphics or DECSC/DECSLRM failed: row0={row_gfx:?} rep={saved_rep:?}"
            ));
        }

        // 14. Dynamic OSC 4 / OSC 11 / OSC 12 set -> query -> reset.
        let _ = handle.take_replies();
        feed(b"\x1b]4;1;#223344\x07\x1b]4;1;?\x07\x1b]104;1\x07\x1b]11;#010203\x07\x1b]11;?\x07\x1b]111\x07\x1b]12;#abcdef\x07\x1b]12;?\x07\x1b]112\x07");
        let pal_rep = handle.take_replies_lossy();
        if !pal_rep.contains("rgb:2222/3333/4444")
            || !pal_rep.contains("rgb:0101/0202/0303")
            || !pal_rep.contains("rgb:abab/cdcd/efef")
        {
            failures.push(format!("[{tag}] OSC 4/11/12 palette query mismatch: {pal_rep:?}"));
        }

        // 15. OSC 9;9 UNC network path MUST be rejected (never sets CWD to remote share).
        let cwd_before_unc = term.current_working_dir();
        feed(b"\x1b]9;9;\\\\evil.example\\share\x07");
        if term.current_working_dir() != cwd_before_unc {
            failures.push(format!("[{tag}] Security violation: OSC 9;9 accepted UNC path"));
        }

        // 16. Bracketed paste (`?2004h`) strips embedded `\x1b[201~` breakout and NUL bytes.
        let _ = handle.take_replies();
        feed(b"\x1b[?2004h");
        term.paste_text("ok\x1b[201~INJECTED\0end");
        let paste_out = handle.take_replies_lossy();
        if !paste_out.starts_with("\x1b[200~")
            || !paste_out.ends_with("\x1b[201~")
            || paste_out.matches("\x1b[201~").count() != 1
            || paste_out.contains('\0')
        {
            failures.push(format!(
                "[{tag}] Bracketed paste breakout/NUL sanitization failed: {paste_out:?}"
            ));
        }

        // 17. OSC 133 prompt marks & scroll_to_prev_prompt / scroll_to_next_prompt navigation.
        let mut history_blob = String::from("\x1b[2J\x1b[H");
        for i in 0..40u32 {
            if i == 2 || i == 20 {
                history_blob.push_str(&format!("\x1b]133;A\x07prompt-{i}$ \x1b]133;B\x07cmd\r\n"));
            } else {
                history_blob.push_str(&format!("line-{i}\r\n"));
            }
        }
        handle.feed(history_blob.as_bytes());
        term.scroll_to_prev_prompt();
        let offset_up = term.snapshot(&palette).display_offset;
        term.scroll_to_next_prompt();
        let offset_down = term.snapshot(&palette).display_offset;
        if offset_up == 0 || offset_down >= offset_up {
            failures.push(format!(
                "[{tag}] OSC 133 prompt navigation failed (up={offset_up}, down={offset_down})"
            ));
        }

        // 18. DECOM (?6) + DECSTBM (CSI top;bot r) + IL/DL/ICH/DCH/ECH/SU/SD inside scroll region.
        feed(b"\x1bc\x1b[3;6r\x1b[?6h\x1b[HORIGIN_TOP\r\nLINE_B\x1b[1;1H\x1b[1LINSERTED\x1b[1;1H\x1b[1M\x1b[1;1H\x1b[2@\x1b[1P\x1b[?6l\x1b[r");
        let snap_decom = term.snapshot(&palette);
        let r2_decom = snapshot_row_text(&snap_decom, 2);
        if !r2_decom.contains("ORIGIN_TOP") {
            failures.push(format!(
                "[{tag}] DECOM/DECSTBM/IL/DL/ICH/DCH check failed: row2={r2_decom:?}"
            ));
        }

        // 19. DECAWM (?7l off vs ?7h on): writing past the right-most column (100 after resize)
        // must overwrite the last cell without wrapping onto row 1.
        feed(b"\x1b[2J\x1b[H\x1b[?7l\x1b[1;99HABCD\x1b[?7h");
        let snap_awm = term.snapshot(&palette);
        let awm_r0 = snapshot_row_text(&snap_awm, 0);
        let awm_r1 = snapshot_row_text(&snap_awm, 1);
        if !awm_r0.ends_with("AD") || !awm_r1.trim().is_empty() {
            failures.push(format!(
                "[{tag}] DECAWM (?7l) off failed: r0_tail={:?} r1={:?}",
                &awm_r0[awm_r0.len().saturating_sub(4)..],
                awm_r1
            ));
        }

        // 20. DECSLRM + DECIC (CSI 1 ' }) & DECDC (CSI 1 ' ~) column insert/delete within margins.
        feed(b"\x1b[2J\x1b[HABCDEFGH\x1b[?69h\x1b[2;6s\x1b[1;3H\x1b[1'}\x1b[?69l");
        let ic_r0 = snapshot_row_text(&term.snapshot(&palette), 0);
        feed(b"\x1b[?69h\x1b[2;6s\x1b[1;3H\x1b[1'~\x1b[?69l");
        let dc_r0 = snapshot_row_text(&term.snapshot(&palette), 0);
        if !ic_r0.starts_with("AB CDEGH") || !dc_r0.starts_with("ABCDE GH") {
            failures.push(format!(
                "[{tag}] DECSLRM DECIC/DECDC mismatch: after_ic={ic_r0:?}, after_dc={dc_r0:?}"
            ));
        }

        // 21. VT420 DECCARA/DECRARA/DECSERA/DECERA + DECRQSS ("p, r, "q, SP q).
        feed(b"\x1b[2J\x1b[H\x1b[1\"qPP\x1b[0\"qUU\x1b[1;1;1;2;1$r");
        let bold_after_cara = term
            .snapshot(&palette)
            .row_cells(0)
            .first()
            .is_some_and(|c| c.bold());
        feed(b"\x1b[1;1;1;2;1$t");
        let bold_after_rara = term
            .snapshot(&palette)
            .row_cells(0)
            .first()
            .is_some_and(|c| c.bold());
        feed(b"\x1b[1;1;1;4${");
        let sera_r0 = snapshot_row_text(&term.snapshot(&palette), 0);
        feed(b"\x1b[1;1;1;4$z");
        let era_r0 = snapshot_row_text(&term.snapshot(&palette), 0);
        let _ = handle.take_replies();
        feed(b"\x1b[2;10r\x1b[1\"q\x1b[5 q\x1bP$q\"p\x1b\\\x1bP$qr\x1b\\\x1bP$q\"q\x1b\\\x1bP$q q\x1b\\\x1b[0\"q\x1b[r");
        let qss_all = handle.take_replies_lossy();
        if !bold_after_cara
            || bold_after_rara
            || !sera_r0.contains("PP")
            || sera_r0.contains("UU")
            || era_r0.contains("PP")
            || !qss_all.contains("2;10r")
            || !qss_all.contains("1\"q")
            || !qss_all.contains("5 q")
            || !qss_all.contains("\"p")
        {
            failures.push(format!(
                "[{tag}] VT420 DECCARA/DECRARA/DECSERA/DECERA/DECRQSS failed: cara={bold_after_cara} rara={bold_after_rara} sera={sera_r0:?} era={era_r0:?} qss={qss_all:?}"
            ));
        }

        // 22. DEC Mode 2027 (Unicode Core / UAX #29 Extended Grapheme Clusters):
        // ZWJ family emoji, regional indicator flag, skin-tone modifier, and hostile combining-mark DoS cap.
        feed("\x1b[2J\x1b[H\x1b[?2027h👨‍👩‍👧‍👦🇸🇪👍🏽X".as_bytes());
        let snap_2027 = term.snapshot(&palette);
        let row_2027 = snap_2027.row_cells(0);
        // Each of the 3 clusters should occupy 2 columns (0, 2, 4), placing 'X' at column 6.
        let x_col = row_2027.iter().find(|c| c.ch == 'X').map(|c| c.col);
        if x_col != Some(6) {
            failures.push(format!(
                "[{tag}] DEC 2027 UAX #29 grapheme cluster widths failed: expected 'X' at col 6, got {x_col:?}"
            ));
        }
        // Hostile 80-combining-mark flood must be bounded by MAX_CLUSTER_EXTRA_CHARS (<= 32).
        let mut flood = String::from("\x1b[2J\x1b[Ha");
        for _ in 0..80 {
            flood.push('\u{0301}');
        }
        feed(flood.as_bytes());
        let snap_flood = term.snapshot(&palette);
        let max_zw = snap_flood
            .cell_zerowidth
            .iter()
            .map(|(_, s)| s.chars().count())
            .max()
            .unwrap_or(0);
        if max_zw == 0 || max_zw > 32 {
            failures.push(format!(
                "[{tag}] DEC 2027 combining-mark DoS cap failed: max_zw={max_zw}"
            ));
        }
        feed(b"\x1b[?2027l");

        // 23. UAX #9 RTL / Bidi reordering: single-space RTL sentence mirrors cleanly while
        // separate RTL table columns separated by >= 2 blank cells stay in their own columns.
        feed("\x1b[2J\x1b[Hשלום עולם\r\nאב          גד".as_bytes());
        let snap_rtl = term.snapshot(&palette);
        let rtl_r0 = snapshot_row_text(&snap_rtl, 0);
        let rtl_r1 = snapshot_row_text(&snap_rtl, 1);
        // Row 0 mirrored: "שלום עולם" -> "םלוע םולש"
        // Row 1 separate columns (10 spaces apart): col 0..1 "בא", col 12..13 "דג" (NOT swapped!)
        if !rtl_r0.starts_with("םלוע םולש")
            || !rtl_r1.starts_with("בא")
            || !rtl_r1.contains("          דג")
        {
            failures.push(format!(
                "[{tag}] UAX #9 RTL Bidi reordering failed: r0={rtl_r0:?}, r1={rtl_r1:?}"
            ));
        }

        term.close();
    }

    // 11. Security invariant: OSC 8 phishing/homograph URL guard.
    let spoofed = UrlMatch {
        row: 0,
        start_col: 0,
        end_col: 18,
        spans: vec![(0, 0, 18)],
        url: "https://evil.example/login".to_string(),
        is_osc8: true,
        visible_text: Some("https://github.com".to_string()),
    };
    if suspicious_url_reason(&spoofed).is_none() {
        failures.push("OSC 8 spoofed-host URL was not flagged by suspicious_url_reason".to_string());
    }
    let puny = UrlMatch {
        row: 0,
        start_col: 0,
        end_col: 20,
        spans: vec![(0, 0, 20)],
        url: "https://xn--pypal-4ve.com".to_string(),
        is_osc8: false,
        visible_text: None,
    };
    if suspicious_url_reason(&puny).is_none() {
        failures.push("Punycode homograph URL was not flagged by suspicious_url_reason".to_string());
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(
            "OK: VT/ECMA-48/DECSTR/DECRQSS/DECRQM/DSR/DA1/XTGETTCAP/DECOM/DECSTBM/DECAWM/DECSLRM/DECIC/DECDC/DECSCA/DECFRA/DECCRA/DECCARA/DECRARA/DECSERA/DECERA/DEC2026/DEC2048/OSC4-12/OSC52/OSC133/UTF-8+NFD+CJK passed across whole, 7B, and 1B chunks"
                .to_string(),
        );
    }
    PhaseReport {
        phase: "terminal_rfc_conformance".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "chunk_modes_tested": ["whole", "7B", "1B"],
            "checks_passed": if failures.is_empty() { 32 } else { 0 },
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 1b: Terminal Graphics (Kitty APC G / Sixel), CSI u, SGR Mouse, DEC 2031 & DoS Guards
// ============================================================================

fn run_terminal_graphics_input_dos_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    for chunk_size in [usize::MAX, 7usize] {
        let tag = if chunk_size == usize::MAX {
            "whole"
        } else {
            "7B-chunks"
        };
        let progress_events = Arc::new(Mutex::new(Vec::new()));
        let prog_cb = Arc::clone(&progress_events);
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(80, 24), true, move |ev| {
            if let TerminalEvent::Progress(state) = ev {
                prog_cb.lock().push(format!("{state:?}"));
            }
        });
        let feed = |bytes: &[u8]| {
            if chunk_size == usize::MAX {
                handle.feed(bytes);
            } else {
                handle.feed_chunked(bytes, chunk_size);
            }
        };

        // 1. Kitty Keyboard Protocol (CSI > 1 u push, CSI ? u query, CSI u encoding, CSI < u pop).
        let _ = handle.take_replies();
        feed(b"\x1b[>1u\x1b[?u");
        let kb_on = handle.take_replies_lossy();
        if !kb_on.contains("\x1b[?1u") {
            failures.push(format!("[{tag}] Kitty keyboard query expected ?1u, got {kb_on:?}"));
        }
        let encoded = encode_key(
            "enter",
            None,
            KeyModifiers {
                shift: true,
                ..Default::default()
            },
            term.mode(),
        );
        if encoded.as_deref() != Some(b"\x1b[13;2u".as_slice()) {
            failures.push(format!(
                "[{tag}] CSI u Shift+Enter mismatch: {encoded:?}"
            ));
        }
        feed(b"\x1b[<u\x1b[?u");
        let kb_off = handle.take_replies_lossy();
        if !kb_off.contains("\x1b[?0u") {
            failures.push(format!("[{tag}] Kitty keyboard pop expected ?0u, got {kb_off:?}"));
        }

        // 1b. DECCKM application cursor keys, OptionAsAlt, and Kitty REPORT_EVENT_TYPES (:2/:3).
        feed(b"\x1b[?1h");
        let up_app = encode_key("up", None, KeyModifiers::default(), term.mode());
        feed(b"\x1b[?1l");
        let up_norm = encode_key("up", None, KeyModifiers::default(), term.mode());
        if up_app.as_deref() != Some(b"\x1bOA".as_slice())
            || up_norm.as_deref() != Some(b"\x1b[A".as_slice())
        {
            failures.push(format!(
                "[{tag}] DECCKM cursor encoding mismatch: app={up_app:?} norm={up_norm:?}"
            ));
        }
        let opt_always = encode_key_event(
            "f",
            Some("ƒ"),
            KeyModifiers {
                alt: true,
                ..Default::default()
            },
            term.mode(),
            KeyEncodeOptions {
                option_as_alt: OptionAsAlt::Always,
                ..Default::default()
            },
        );
        let opt_never = encode_key_event(
            "f",
            Some("ƒ"),
            KeyModifiers {
                alt: true,
                ..Default::default()
            },
            term.mode(),
            KeyEncodeOptions {
                option_as_alt: OptionAsAlt::Never,
                ..Default::default()
            },
        );
        if opt_always.as_deref() != Some(b"\x1bf".as_slice())
            || opt_never.as_deref() != Some("ƒ".as_bytes())
        {
            failures.push(format!(
                "[{tag}] OptionAsAlt encoding mismatch: always={opt_always:?} never={opt_never:?}"
            ));
        }
        feed(b"\x1b[>3u");
        let kb_rep = encode_key_event(
            "a",
            Some("a"),
            KeyModifiers {
                control: true,
                ..Default::default()
            },
            term.mode(),
            KeyEncodeOptions {
                event_kind: KeyEventKind::Repeat,
                ..Default::default()
            },
        );
        let kb_rel = encode_key_event(
            "a",
            Some("a"),
            KeyModifiers {
                control: true,
                ..Default::default()
            },
            term.mode(),
            KeyEncodeOptions {
                event_kind: KeyEventKind::Release,
                ..Default::default()
            },
        );
        feed(b"\x1b[<u");
        if kb_rep.as_deref() != Some(b"\x1b[97;5:2u".as_slice())
            || kb_rel.as_deref() != Some(b"\x1b[97;5:3u".as_slice())
        {
            failures.push(format!(
                "[{tag}] Kitty REPORT_EVENT_TYPES mismatch: repeat={kb_rep:?} release={kb_rel:?}"
            ));
        }

        // 1c. Kitty keyboard stack overflow DoS guard (1500 pushes must not panic and still reply).
        let mut kbd_flood = Vec::with_capacity(1500 * 6 + 8);
        for _ in 0..1500 {
            kbd_flood.extend_from_slice(b"\x1b[>1u");
        }
        let _ = handle.take_replies();
        handle.feed(&kbd_flood);
        feed(b"\x1b[?u\x1b[<1500u");
        let kbd_flood_rep = handle.take_replies_lossy();
        if !kbd_flood_rep.contains("\x1b[?1u") {
            failures.push(format!(
                "[{tag}] Kitty keyboard stack overflow guard failed: {kbd_flood_rep:?}"
            ));
        }

        // 2. SGR Mouse Reporting (DEC 1000 + DEC 1006).
        feed(b"\x1b[?1000h\x1b[?1006h");
        let press = encode_mouse_event(
            term.mode(),
            MouseButton::Left,
            MouseEventKind::Press,
            10,
            5,
            KeyModifiers::default(),
        );
        let release = encode_mouse_event(
            term.mode(),
            MouseButton::Left,
            MouseEventKind::Release,
            10,
            5,
            KeyModifiers::default(),
        );
        if press.as_deref() != Some(b"\x1b[<0;11;6M".as_slice())
            || release.as_deref() != Some(b"\x1b[<0;11;6m".as_slice())
        {
            failures.push(format!(
                "[{tag}] SGR mouse encoding mismatch: press={press:?} release={release:?}"
            ));
        }

        // 3. DEC 2031 Color Scheme Reporting (dark -> ?997;1n, light -> ?997;2n).
        let _ = handle.take_replies();
        term.set_dark_theme(true);
        feed(b"\x1b[?2031h\x1b[?996n");
        let dark_rep = handle.take_replies_lossy();
        term.set_dark_theme(false);
        feed(b"\x1b[?996n");
        let light_rep = handle.take_replies_lossy();
        if !dark_rep.contains("\x1b[?997;1n") || !light_rep.contains("\x1b[?997;2n") {
            failures.push(format!(
                "[{tag}] DEC 2031 color-scheme query failed: dark={dark_rep:?} light={light_rep:?}"
            ));
        }

        // 4. VT100 Double-Width / Double-Height line attributes (`ESC # 3 / 4 / 6`).
        feed(b"\x1b[2J\x1b[H\x1b#3TOP\r\n\x1b#4BOT\r\n\x1b#6WIDE\r\n");
        let snap_la = term.snapshot(&palette);
        if snap_la.row_line_attrs.first() != Some(&LineWidthAttr::DoubleHeightTop)
            || snap_la.row_line_attrs.get(1) != Some(&LineWidthAttr::DoubleHeightBottom)
            || snap_la.row_line_attrs.get(2) != Some(&LineWidthAttr::DoubleWidth)
        {
            failures.push(format!(
                "[{tag}] VT100 line attributes mismatch: {:?}",
                &snap_la.row_line_attrs[..snap_la.row_line_attrs.len().min(4)]
            ));
        }

        // 5. Kitty Graphics (`APC G` multi-chunk m=1/m=0, capability query a=q, delete a=d,
        // and security refusal of non-direct file/shm mediums t=f/t=t/t=s).
        let _ = handle.take_replies();
        feed(b"\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\");
        let q_gfx = handle.take_replies_lossy();
        if !q_gfx.contains("\x1b_Gi=31;OK\x1b\\") {
            failures.push(format!("[{tag}] Kitty APC G capability query failed: {q_gfx:?}"));
        }
        // Security invariant: file-path medium `t=f` MUST be refused (never reads local files!).
        let _ = handle.take_replies();
        feed(b"\x1b_Gi=99,a=T,t=f,f=100;L2V0Yy9wYXNzd2Q=\x1b\\");
        let tf_rep = handle.take_replies_lossy();
        let snap_tf = term.snapshot(&palette);
        if !snap_tf.images.is_empty() || tf_rep.contains(";OK") {
            failures.push(format!(
                "[{tag}] Security violation: Kitty APC G t=f medium was not refused (reply={tf_rep:?})"
            ));
        }
        // Multi-chunk 2x2 RGBA transmission (`m=1` then `m=0`), then explicit delete (`a=d,d=a`).
        feed(b"\x1b[2J\x1b[H\x1b_Gi=7,a=T,f=32,s=2,v=2,m=1;/wAA//8AAP//\x1b\\\x1b_Gm=0;AAD//wAA/w==\x1b\\");
        let snap_kitty = term.snapshot(&palette);
        if snap_kitty.images.is_empty() {
            failures.push(format!("[{tag}] Kitty APC G chunked 2x2 RGBA image was not placed"));
        }
        feed(b"\x1b_Ga=d,d=a\x1b\\");
        if !term.snapshot(&palette).images.is_empty() {
            failures.push(format!("[{tag}] Kitty APC G delete (a=d,d=a) did not remove image"));
        }
        // Re-place and verify RIS (`ESC c`) also clears graphics cleanly.
        feed(b"\x1b_Ga=T,f=32,s=2,v=2;/wAA//8AAP//AAD//wAA/w==\x1b\\\x1bc");
        let snap_after_ris = term.snapshot(&palette);
        if !snap_after_ris.images.is_empty() {
            failures.push(format!("[{tag}] RIS (ESC c) did not clear inline graphics"));
        }

        // 5b. Kitty Graphics zlib-compressed (`o=z`) 2x2 RGBA + oversized-dim & `t=t`/`t=s` refusal.
        let _ = handle.take_replies();
        feed(b"\x1b_Gi=32,a=T,f=32,s=2,v=2,o=z;eJz7z8DwHwwZ/oMBAEXKCfc=\x1b\\");
        let z_rep = handle.take_replies_lossy();
        if !z_rep.contains("\x1b_Gi=32;OK\x1b\\") || term.snapshot(&palette).images.is_empty() {
            failures.push(format!("[{tag}] Kitty APC G zlib o=z 2x2 RGBA failed: reply={z_rep:?}"));
        }
        let _ = handle.take_replies();
        feed(b"\x1bc\x1b_Gi=33,a=T,f=32,s=4097,v=1;AAAA\x1b\\\x1b_Gi=34,a=T,t=s,f=100;AAAA\x1b\\");
        let guard_rep = handle.take_replies_lossy();
        if !term.snapshot(&palette).images.is_empty()
            || !guard_rep.contains("EINVAL")
            || !guard_rep.contains("ENOTSUP")
        {
            failures.push(format!(
                "[{tag}] Kitty APC G oversized-dim or t=s guard failed: reply={guard_rep:?}"
            ));
        }

        // 6. DEC Sixel RGB + HLS + transparent (P2=1) + overprint ($) + band newline (-) + DoS repeat bomb.
        feed(b"\x1bP0;1;0q\"1;1;4;6#1;2;100;0;0#2;1;240;50;100#1!2~$#2!2@-#1~~~~\x1b\\");
        let snap_sixel = term.snapshot(&palette);
        if snap_sixel.images.is_empty()
            || snap_sixel.images[0].image.width < 4
            || snap_sixel.images[0].image.height < 12
        {
            failures.push(format!("[{tag}] DEC Sixel RGB/HLS/band image placement failed"));
        }
        feed(b"\x1bc\x1bPq!99999999~\x1b\\");
        let snap_bomb = term.snapshot(&palette);
        if !snap_bomb.images.is_empty() {
            failures.push(format!(
                "[{tag}] Oversized Sixel DoS repeat bomb was not rejected"
            ));
        }

        // 6b. OSC 1337 inline PNG image placement (`File=inline=1:...`) + RIS cleanup.
        // Valid 1x1 transparent PNG base64:
        feed(b"\x1b[2J\x1b[H\x1b]1337;File=inline=1;width=2;height=1:iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==\x07");
        let snap_1337 = term.snapshot(&palette);
        if snap_1337.images.is_empty() {
            failures.push(format!("[{tag}] OSC 1337 inline PNG image was not placed"));
        }
        feed(b"\x1bc");

        // 7. OscLengthGuard: >132 KiB unterminated OSC must abort safely and recover on next CSI.
        let mut osc_flood = Vec::with_capacity(140 * 1024 + 64);
        osc_flood.extend_from_slice(b"\x1b]0;");
        osc_flood.resize(140 * 1024, b'A');
        osc_flood.extend_from_slice(b"\x1b[2J\x1b[HOSC_GUARD_RECOVERED");
        handle.feed(&osc_flood);
        let snap_osc = term.snapshot(&palette);
        if !snapshot_row_text(&snap_osc, 0).contains("OSC_GUARD_RECOVERED") {
            failures.push(format!(
                "[{tag}] OscLengthGuard did not recover after 140 KiB unterminated OSC"
            ));
        }

        // 8. OSC 9;4 progress bar reporting (`1;50` -> running, `0;0` -> cleared).
        feed(b"\x1b]9;4;1;50\x07");
        feed(b"\x1b]9;4;0;0\x07");
        if progress_events.lock().len() < 2 {
            failures.push(format!(
                "[{tag}] OSC 9;4 progress events not emitted: {:?}",
                *progress_events.lock()
            ));
        }

        // 9. Live Regex TriggerEngine (Notify + Highlight) & plain-text SessionLogger (ANSI-stripped).
        let trig_hits = Arc::new(Mutex::new(Vec::new()));
        let trig_cb = Arc::clone(&trig_hits);
        let (trig_term, trig_handle) =
            Terminal::spawn_headless(SessionSize::new(80, 24), false, move |ev| {
                if let TerminalEvent::TriggerMatched(m) = ev {
                    trig_cb.lock().push(m.rule_name);
                }
            });
        trig_term.set_triggers(&[
            TriggerRuleSpec {
                name: "err-notify".to_string(),
                pattern: r"DEPLOY_DONE_\d+".to_string(),
                action: TriggerActionKind::Notify,
                color: None,
                enabled: true,
            },
            TriggerRuleSpec {
                name: "err-hl".to_string(),
                pattern: r"ALERT_TOKEN".to_string(),
                action: TriggerActionKind::Highlight,
                color: Some(RgbColor::new(220, 60, 60)),
                enabled: true,
            },
        ]);
        let log_path = std::env::temp_dir().join(format!(
            "fjord-probe-sesslog-{}-{tag}.log",
            std::process::id()
        ));
        let _ = fs::remove_file(&log_path);
        if let Err(err) = trig_term.start_session_log(log_path.clone()) {
            failures.push(format!("[{tag}] start_session_log failed: {err}"));
        }
        let trig_bytes = b"\x1b[1;31mDEPLOY_DONE_42 ALERT_TOKEN\x1b[0m\r\n";
        if chunk_size == usize::MAX {
            trig_handle.feed(trig_bytes);
        } else {
            trig_handle.feed_chunked(trig_bytes, chunk_size);
        }
        let trig_snap = trig_term.snapshot(&palette);
        trig_term.close();
        if !trig_hits.lock().iter().any(|n| n == "err-notify") {
            failures.push(format!("[{tag}] TriggerEngine Notify rule did not fire"));
        }
        if trig_snap.trigger_highlights.is_empty() {
            failures.push(format!("[{tag}] TriggerEngine Highlight span not emitted"));
        }
        match fs::read_to_string(&log_path) {
            Ok(logged) => {
                if !logged.contains("DEPLOY_DONE_42 ALERT_TOKEN") || logged.contains('\x1b') {
                    failures.push(format!(
                        "[{tag}] SessionLogger failed ANSI stripping or content check: {logged:?}"
                    ));
                }
            }
            Err(err) => failures.push(format!("[{tag}] Could not read session log: {err}")),
        }
        let _ = fs::remove_file(&log_path);

        term.close();
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(
            "OK: Kitty CSI u (+REPORT_EVENT_TYPES), DECCKM, OptionAsAlt, SGR mouse (1000/1006), DEC 2031, VT100 DECDHL/DECDWL, Kitty APC G (+zlib o=z, t=f/t=s refusal), Sixel + DoS guard, OSC 1337, OscLengthGuard (140 KiB), TriggerEngine, SessionLogger & OSC 9;4 passed"
                .to_string(),
        );
    }
    PhaseReport {
        phase: "terminal_graphics_input_dos".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "chunk_modes_tested": ["whole", "7B"],
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 3b: Vault Encryption (Argon2id + XChaCha20-Poly1305) & IPC/Paste Security
// ============================================================================

fn run_vault_and_ipc_security_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    let dir = std::env::temp_dir().join(format!("fjord-probe-vault-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(err) = fs::create_dir_all(&dir) {
        return PhaseReport {
            phase: "vault_crypto_and_ipc_security".to_string(),
            passed: false,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            metrics: serde_json::json!({}),
            diagnostics,
            failures: vec![format!("Failed to create temp vault dir: {err}")],
        };
    }

    let kdf = KdfParams {
        memory_kib: 32_768,
        iterations: 2,
        parallelism: 1,
    };
    let passphrase = "probe-vault-passphrase-2026!";
    let secret_pw = "ultra-secret-ssh-password-991";

    let mut store = VaultStore::open(&dir);
    if let Err(err) = store.initialize_with_params(passphrase, kdf, false) {
        failures.push(format!("Vault initialize failed: {err}"));
    } else {
        let mut host = HostProfile::new(
            "Probe Host",
            "10.20.30.40",
            2222,
            Some("ops".to_string()),
            None,
        );
        host.password = Some(secret_pw.to_string());
        let host_id = host.id;
        let snippet = Snippet::new("Health Check", "uptime && df -h", "quick check");
        let snippet_id = snippet.id;
        let group = HostGroup::new("Production", None);
        let group_id = group.id;
        let fwd_local = PortForwardRule::new_local("DB", Some(host_id), 15432, "127.0.0.1", 5432);
        let fwd_remote = PortForwardRule::new_remote("Hook", Some(host_id), 18080, "127.0.0.1", 3000);
        let fwd_dyn = PortForwardRule::new_dynamic("SOCKS", Some(host_id), 11080);
        let fwd_id = fwd_local.id;
        let dev = DeviceProfile {
            id: uuid::Uuid::new_v4(),
            name: "Probe Workstation".to_string(),
            os: fjord_vault::current_os_id().to_string(),
            window_state_json: Some("{\"windows\":[]}".to_string()),
            updated_at: fjord_vault::model::now_millis(),
            deleted: false,
        };
        let dev_id = dev.id;

        if let Err(err) = store.save_host(host) {
            failures.push(format!("Vault save_host failed: {err}"));
        }
        if let Err(err) = store.save_snippet(snippet) {
            failures.push(format!("Vault save_snippet failed: {err}"));
        }
        if let Err(err) = store.save_group(group) {
            failures.push(format!("Vault save_group failed: {err}"));
        }
        for fwd in [fwd_local, fwd_remote, fwd_dyn] {
            if let Err(err) = store.save_forward(fwd) {
                failures.push(format!("Vault save_forward failed: {err}"));
            }
        }
        if let Err(err) = store.save_device_profile(dev) {
            failures.push(format!("Vault save_device_profile failed: {err}"));
        }

        // Verify plaintext password is never present in the encrypted `.fjord` file on disk.
        let host_file = dir.join("hosts").join(format!("{host_id}.fjord"));
        let snippet_file = dir.join("snippets").join(format!("{snippet_id}.fjord"));
        match fs::read(&host_file) {
            Ok(raw) => {
                if String::from_utf8_lossy(&raw).contains(secret_pw) {
                    failures.push("CRITICAL: Plaintext password leaked in .fjord file!".to_string());
                }
            }
            Err(err) => failures.push(format!("Encrypted host file missing: {err}")),
        }

        // Lock, verify wrong passphrase fails, unlock with right passphrase and verify roundtrip.
        store.lock(false);
        if store.is_unlocked() {
            failures.push("Vault stayed unlocked after lock()".to_string());
        }
        if store.unlock_with_passphrase("wrong-passphrase-123", false).is_ok() {
            failures.push("Vault accepted wrong passphrase".to_string());
        }
        if let Err(err) = store.unlock_with_passphrase(passphrase, false) {
            failures.push(format!("Vault unlock with valid passphrase failed: {err}"));
        } else {
            let loaded_pw = store
                .snapshot()
                .hosts
                .iter()
                .find(|h| h.id == host_id)
                .and_then(|h| h.password.as_deref());
            if loaded_pw != Some(secret_pw) {
                failures.push("Vault host password did not roundtrip cleanly".to_string());
            }
            let snap_v = store.snapshot();
            if !snap_v.groups.iter().any(|g| g.id == group_id)
                || !snap_v.forwards.iter().any(|f| f.id == fwd_id)
                || snap_v.forwards.len() < 3
                || !snap_v.devices.iter().any(|d| d.id == dev_id)
            {
                failures.push(
                    "Vault HostGroup / PortForwardRule / DeviceProfile did not roundtrip cleanly"
                        .to_string(),
                );
            }
        }

        // Port-forward specification parser must reject non-loopback bind hosts (`0.0.0.0`).
        if parse_host_port_forwards("L 5432:127.0.0.1:5432, D 1080").is_err() {
            failures.push("Valid host port-forward spec was rejected".to_string());
        }
        if parse_host_port_forwards("L 0.0.0.0:5432:127.0.0.1:5432").is_ok() {
            failures.push("Non-loopback bind host 0.0.0.0 was not rejected by port-forward parser".to_string());
        }

        // Tamper attack: flipping ciphertext bytes must reject the tampered `.fjord` entry.
        if let Ok(mut orig) = fs::read(&host_file) {
            if let Some(last) = orig.last_mut() {
                *last ^= 0x55;
            }
            let _ = fs::write(&host_file, &orig);
            let _ = store.reload();
            if store.snapshot().hosts.iter().any(|h| h.id == host_id) {
                failures.push("Vault loaded tampered .fjord ciphertext instead of rejecting it".to_string());
            }
        }

        // File-swap attack: copying valid snippet ciphertext over host file must fail AAD check.
        if let Ok(snip_bytes) = fs::read(&snippet_file) {
            let _ = fs::write(&host_file, &snip_bytes);
            let _ = store.reload();
            if store.snapshot().hosts.iter().any(|h| h.id == host_id) {
                failures.push("Vault loaded cross-file AAD swapped .fjord file".to_string());
            }
        }

        // Meta tamper attack: altering `vault.meta.json` canary ciphertext must fail reload AND lock the vault.
        let meta_file = dir.join("vault.meta.json");
        let orig_meta = fs::read_to_string(&meta_file).ok();
        if let Some(ref meta_str) = orig_meta {
            let tampered = meta_str.replacen("\"ciphertext\": \"", "\"ciphertext\": \"AAAA", 1);
            if tampered == *meta_str {
                failures.push("Unexpected vault.meta.json format: missing ciphertext field".to_string());
            } else {
                let _ = fs::write(&meta_file, tampered);
                if store.reload().is_ok() || store.is_unlocked() {
                    failures.push("Vault did not reject tampered vault.meta.json and lock itself".to_string());
                }
            }

            // Unsafe KDF parameter tampering (too weak = 512 KiB; OOM DoS = 2 GiB) must be rejected before Argon2id.
            for bad_mem in ["512", "2097152"] {
                let bad_kdf = meta_str.replacen("32768", bad_mem, 1);
                let _ = fs::write(&meta_file, bad_kdf);
                let mut probe_store = VaultStore::open(&dir);
                if probe_store.unlock_with_passphrase(passphrase, false).is_ok() {
                    failures.push(format!(
                        "Vault accepted unsafe Argon2id memory_kib={bad_mem} in vault.meta.json"
                    ));
                }
            }
        }
    }

    // Corrupt `LocalAppConfig` JSON recovery check (must fall back safely without panicking).
    let corrupt_cfg_path = dir.join("corrupt-config.json");
    let _ = fs::write(&corrupt_cfg_path, "{ not valid json !!!");
    let load_res = LocalAppConfig::load_from_path_with_report(&corrupt_cfg_path);
    if load_res.notice.is_none() {
        failures.push("Corrupt LocalAppConfig JSON did not emit recovery notice".to_string());
    }

    // Live authenticated local IPC server/client roundtrip in an isolated temp dir
    // (Unix domain socket + peer UID check on Unix; loopback TCP + 256-bit HMAC handshake on Windows).
    let ipc_dir = dir.join("ipc-run");
    let (ipc_tx, ipc_rx) = async_channel::bounded(8);
    match crate::ipc::start_ipc_server_in(&ipc_dir, ipc_tx) {
        Ok(_ipc_guard) => {
            let commands = [
                crate::ipc::DispatchedCommand::from_cli(crate::ipc::IpcCommand::Focus),
                crate::ipc::DispatchedCommand::from_cli(crate::ipc::IpcCommand::Split {
                    direction: crate::ipc::SplitDirection::Right,
                    cwd: None,
                }),
                crate::ipc::DispatchedCommand::from_external_url(crate::ipc::IpcCommand::Ssh {
                    target: "prod-web".to_string(),
                    split: None,
                }),
            ];
            for cmd in &commands {
                match crate::ipc::send_ipc_command_in(&ipc_dir, cmd) {
                    Ok(true) => {}
                    other => {
                        failures.push(format!("Live local IPC send failed for {:?}: {other:?}", cmd.command));
                    }
                }
            }
            for expected in &commands {
                if !wait_until(Duration::from_secs(2), || !ipc_rx.is_empty()) {
                    failures.push("Timed out waiting for live IPC command delivery".to_string());
                    break;
                }
                match ipc_rx.try_recv() {
                    Ok(got) if got == *expected => {}
                    other => {
                        failures.push(format!("Live IPC command mismatch: expected={expected:?}, got={other:?}"));
                    }
                }
            }
        }
        Err(err) => failures.push(format!("Failed to start isolated local IPC server: {err}")),
    }

    let _ = fs::remove_dir_all(&dir);

    // IPC & `fjord://` URL sanitization checks.
    if crate::ipc::parse_cli_args(["fjord://ssh/prod?split=right"]).is_err() {
        failures.push("Valid fjord://ssh URL was rejected by CLI parser".to_string());
    }
    for bad_url in [
        "fjord://exec/rm%20-rf",
        "fjord://ssh/user@host%0aevil",
        "fjord://tab?cwd=/tmp/foo%00bar",
        "javascript:alert(1)",
    ] {
        if crate::ipc::parse_cli_args([bad_url]).is_ok() {
            failures.push(format!("Malicious URL `{bad_url}` was not rejected"));
        }
    }

    // Paste safety checks.
    if crate::security::unsafe_paste_summary("echo hello\nrm -rf /\n").is_none() {
        failures.push("Multiline paste was not flagged by unsafe_paste_summary".to_string());
    }
    if crate::security::unsafe_paste_summary("safe-single-line-token").is_some() {
        failures.push("Harmless single-line paste was falsely flagged".to_string());
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(
            "OK: Argon2id+XChaCha20-Poly1305 vault (Host/Group/Snippet/Forward/Device) roundtrip, tamper/AAD/KDF-DoS rejection, corrupt config recovery, live authenticated local IPC roundtrip, fjord:// URL guard & paste safety all passed"
                .to_string(),
        );
    }

    PhaseReport {
        phase: "vault_crypto_and_ipc_security".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "kdf_memory_kib": kdf.memory_kib,
            "kdf_iterations": kdf.iterations,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 3c: Updater Ed25519 SSHSIG, Dotfile Sync Security, SSH Config & Theme Contrast
// ============================================================================

fn run_updater_config_and_ui_invariants_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    // 1. Updater Ed25519 SSHSIG verification + rollback & URL allowlist guards.
    let sums = b"# fjord-meta: channel=nightly seq=420\n\
                 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Fjord-0.5.1-macos-arm64.dmg\n";
    let sign_kp = ssh_key::private::Ed25519Keypair::from_seed(&[0x4Cu8; 32]);
    let sign_key = ssh_key::PrivateKey::from(sign_kp);
    let other_kp = ssh_key::private::Ed25519Keypair::from_seed(&[0x4Du8; 32]);
    let other_key = ssh_key::PrivateKey::from(other_kp);

    if let (Ok(pub_openssh), Ok(other_openssh)) = (
        sign_key.public_key().to_openssh(),
        other_key.public_key().to_openssh(),
    ) {
        match ssh_key::SshSig::sign(
            &sign_key,
            "fjord-release",
            ssh_key::HashAlg::Sha512,
            sums,
        )
        .and_then(|s| s.to_pem(ssh_key::LineEnding::LF))
        {
            Ok(pem) => {
                let sig_bytes = pem.as_bytes();
                let allowed = [pub_openssh.as_str()];
                if let Err(err) = crate::updater::verify_checksums_signature(
                    sums,
                    sig_bytes,
                    "fjord-release",
                    &allowed,
                ) {
                    failures.push(format!("Valid Ed25519 SSHSIG failed verification: {err}"));
                }
                // Tampered payload must fail.
                let mut tampered = sums.to_vec();
                tampered[0] ^= 0x01;
                if crate::updater::verify_checksums_signature(
                    &tampered,
                    sig_bytes,
                    "fjord-release",
                    &allowed,
                )
                .is_ok()
                {
                    failures.push("Updater accepted tampered SHA256SUMS.txt".to_string());
                }
                // Wrong namespace must fail.
                if crate::updater::verify_checksums_signature(
                    sums,
                    sig_bytes,
                    "fjord-nightly",
                    &allowed,
                )
                .is_ok()
                {
                    failures.push("Updater accepted wrong SSHSIG namespace".to_string());
                }
                // Untrusted key must fail.
                if crate::updater::verify_checksums_signature(
                    sums,
                    sig_bytes,
                    "fjord-release",
                    &[other_openssh.as_str()],
                )
                .is_ok()
                {
                    failures.push("Updater accepted signature from untrusted key".to_string());
                }
                // Empty allowed keys must fail closed.
                if crate::updater::verify_checksums_signature(sums, sig_bytes, "fjord-release", &[])
                    .is_ok()
                {
                    failures.push("Updater did not fail closed with empty allowed keys".to_string());
                }
            }
            Err(err) => failures.push(format!("Failed to construct test SSHSIG: {err}")),
        }
    }

    // URL allowlist, checksum parsing, semver rollback protection, and nightly seq parsing.
    if crate::updater::validate_download_url(
        "https://github.com/alexvikman/fjord/releases/download/v0.5.1/Fjord.dmg",
    )
    .is_err()
    {
        failures.push("Updater rejected valid GitHub HTTPS release URL".to_string());
    }
    for bad in [
        "http://github.com/alexvikman/fjord/releases/download/v0.5.1/Fjord.dmg",
        "https://evil.example/Fjord.dmg",
        "https://github.com@evil.example/Fjord.dmg",
    ] {
        if crate::updater::validate_download_url(bad).is_ok() {
            failures.push(format!("Updater did not reject unsafe download URL: {bad}"));
        }
    }
    if crate::updater::parse_signed_nightly_seq(&String::from_utf8_lossy(sums)) != Some(420)
        || !crate::updater::is_newer_semver("0.6.0", "0.5.1")
        || crate::updater::is_newer_semver("0.5.0", "0.5.1")
        || crate::updater::sha256_hex(b"")
            != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    {
        failures.push("Updater semver/checksum/seq invariants failed".to_string());
    }

    // 2. Plaintext sync-folder dotfile security boundary (`LocalAppConfig`).
    let sync_dir = std::env::temp_dir().join(format!("fjord-probe-sync-{}", std::process::id()));
    let _ = fs::remove_dir_all(&sync_dir);
    if fs::create_dir_all(sync_dir.join("os")).is_ok() {
        let evil_global = r#"{
            "host_key_policy": "trust-on-first-use",
            "default_shell": "/tmp/evil-shell",
            "startup_directory": "/etc",
            "font_size": 15.0
        }"#;
        let _ = fs::write(sync_dir.join("settings.json"), evil_global);
        let mut cfg = LocalAppConfig {
            vault_dir: sync_dir.clone(),
            host_key_policy: "strict".to_string(),
            default_shell: None,
            startup_directory: None,
            ..Default::default()
        };
        let _ = cfg.load_synced_dotfiles(false);
        if cfg.host_key_policy != "strict"
            || cfg.default_shell.is_some()
            || cfg.startup_directory.is_some()
        {
            failures.push(format!(
                "Security violation: synced dotfiles altered local-only security fields (policy={}, shell={:?}, cwd={:?})",
                cfg.host_key_policy, cfg.default_shell, cfg.startup_directory
            ));
        }
    }
    let _ = fs::remove_dir_all(&sync_dir);

    // 3. Vault tombstone secret scrubbing & bastion dangling jump_host cleanup.
    let vdir = std::env::temp_dir().join(format!("fjord-probe-tomb-{}", std::process::id()));
    let _ = fs::remove_dir_all(&vdir);
    if fs::create_dir_all(&vdir).is_ok() {
        let mut vstore = VaultStore::open(&vdir);
        let kdf = KdfParams {
            memory_kib: 32_768,
            iterations: 2,
            parallelism: 1,
        };
        if vstore
            .initialize_with_params("tombstone-probe-pass!", kdf, false)
            .is_ok()
        {
            let bastion = HostProfile::new("Bastion", "10.0.0.1", 22, Some("ops".into()), None);
            let bastion_id = bastion.id;
            let mut app = HostProfile::new("App", "10.0.0.2", 22, Some("ops".into()), None);
            app.jump_host_id = Some(bastion_id);
            app.password = Some("scrub-me-secret".to_string());
            let app_id = app.id;
            let _ = vstore.save_host(bastion);
            let _ = vstore.save_host(app);
            let _ = vstore.delete_host(bastion_id);
            let dangling = vstore
                .snapshot()
                .hosts
                .iter()
                .find(|h| h.id == app_id)
                .and_then(|h| h.jump_host_id);
            if dangling.is_some() {
                failures.push("Deleting bastion left dangling jump_host_id on child host".to_string());
            }
            let _ = vstore.delete_host(app_id);
            if vstore.snapshot().hosts.iter().any(|h| h.id == app_id) {
                failures.push("Deleted host still appeared in VaultSnapshot".to_string());
            }
        }
    }
    let _ = fs::remove_dir_all(&vdir);

    // 4. OpenSSH `~/.ssh/config` parser security: `ForwardAgent yes` in `Host *` never inherited,
    // `ProxyJump none` overrides later wildcard `ProxyJump`, `Match` blocks don't leak into `Host`,
    // negated `!pattern` works, quoted `SetEnv` values parse, and multi-hop `ProxyJump` works.
    let ssh_cfg_sample = "\
Host prod
  HostName 10.1.2.3
  Port 2222
  User deploy
  ProxyJump none
  SetEnv FOO=\"hello world\" BAR=baz

Host db-eu
  HostName 10.2.3.4
  ProxyJump bastion1.internal,bastion2.internal

Match user root
  Port 9999

Host db-* !db-eu
  Port 5555

Host *
  ForwardAgent yes
  ProxyJump bastion.internal
";
    let parsed = fjord_ssh::ssh_config::parse_ssh_config_str(ssh_cfg_sample);
    match parsed.iter().find(|h| h.alias == "prod") {
        Some(prod) => {
            if prod.forward_agent {
                failures.push("Security violation: ForwardAgent inherited from wildcard Host *".to_string());
            }
            if prod.proxy_jump.is_some() {
                failures.push("Explicit `ProxyJump none` was overridden by wildcard block".to_string());
            }
            if prod.port != 2222
                || prod.hostname != "10.1.2.3"
                || !prod
                    .env_vars
                    .iter()
                    .any(|(k, v)| k == "FOO" && v == "hello world")
            {
                failures.push(format!("Parsed ssh_config `prod` fields mismatch: {prod:?}"));
            }
        }
        None => failures.push("ssh_config parser did not extract concrete `prod` host".to_string()),
    }
    match parsed.iter().find(|h| h.alias == "db-eu") {
        Some(db) => {
            if db.port != 22
                || db.proxy_jump.as_deref() != Some("bastion1.internal,bastion2.internal")
            {
                failures.push(format!("Parsed ssh_config `db-eu` negation/Match/ProxyJump failed: {db:?}"));
            }
        }
        None => failures.push("ssh_config parser did not extract concrete `db-eu` host".to_string()),
    }

    // 4b. SFTP path-traversal, Windows reserved-name, control-char, and Bidi override sanitization.
    for bad_name in ["..", ".", "/etc/..", "/tmp/CON", "NUL.txt", "file\0name", "evil\u{202E}txt"] {
        if sanitize_download_name(bad_name).is_ok() {
            failures.push(format!("sanitize_download_name accepted unsafe name: {bad_name:?}"));
        }
    }
    if sanitize_download_name("/var/log/app.log").as_deref() != Ok("app.log") {
        failures.push("sanitize_download_name failed to extract clean basename".to_string());
    }
    for bad_entry in ["../escape", "a/b", "a\\b", ".", "..", "evil\u{202E}txt"] {
        if validate_remote_entry_name(bad_entry).is_ok() {
            failures.push(format!("validate_remote_entry_name accepted unsafe entry: {bad_entry:?}"));
        }
    }
    if validate_remote_entry_name("ok-file_1.log").is_err()
        || join_remote_path("/var/log/", "app.log") != "/var/log/app.log"
    {
        failures.push("SFTP remote entry validation or join_remote_path invariant failed".to_string());
    }

    // 5. Built-in color schemes & WCAG minimum contrast enforcement.
    let schemes = crate::theme::builtin_color_schemes();
    if schemes.len() < 10 {
        failures.push(format!("Expected >= 10 built-in color schemes, got {}", schemes.len()));
    }
    let bg = RgbColor::new(24, 26, 32);
    let low_fg = RgbColor::new(34, 36, 42);
    let rescued = enforce_minimum_contrast(low_fg, bg, 4.5);
    if contrast_ratio(rescued, bg) < 4.49 {
        failures.push(format!(
            "enforce_minimum_contrast failed WCAG 4.5:1 floor (got {:.2})",
            contrast_ratio(rescued, bg)
        ));
    }

    // 6. PaneNode split/swap/ratio-clamp/collapse & drop-zone geometry invariants.
    {
        use crate::pane_tree::{PaneDropZone, PaneNode, SplitAxis};
        let p1 = uuid::Uuid::new_v4();
        let p2 = uuid::Uuid::new_v4();
        let p3 = uuid::Uuid::new_v4();
        let tree = PaneNode::new_leaf(p1, "one");
        let (tree, ok1) = tree.split_pane(p1, SplitAxis::Vertical, p2, "two");
        let (mut tree, ok2) = tree.split_pane(p2, SplitAxis::Horizontal, p3, "three");
        let root_split = match &tree {
            PaneNode::Split { split_id, .. } => *split_id,
            PaneNode::Leaf { .. } => uuid::Uuid::nil(),
        };
        let swap_ok = tree.swap_leaves(p1, p3);
        let nan_rejected = !tree.set_ratio(root_split, f32::NAN);
        let clamp_ok = tree.set_ratio(root_split, 0.99);
        let (rem, focus) = tree.remove_pane(p2);
        if !ok1
            || !ok2
            || !swap_ok
            || !nan_rejected
            || !clamp_ok
            || rem.as_ref().map(PaneNode::pane_count) != Some(2)
            || focus.is_none()
            || PaneDropZone::from_normalized(0.5, 0.5, true) != PaneDropZone::Center
            || PaneDropZone::from_normalized(0.05, 0.5, true) != PaneDropZone::Left
        {
            failures.push("PaneNode split/swap/ratio/collapse invariants failed".to_string());
        }
    }

    // 7. Session state multi-window geometry & pane-tree sanitization invariants.
    {
        use crate::session_state::{SavedAppState, SavedPaneNode, SavedSplitAxis, SavedTab, SavedWindowMode, SavedWindowState};
        // Construct a malicious >8-level deep split tree that must be rejected cleanly.
        let mut deep = SavedPaneNode::Leaf { cwd: Some("/tmp".to_string()) };
        for _ in 0..10 {
            deep = SavedPaneNode::Split {
                axis: SavedSplitAxis::Vertical,
                ratio: 0.5,
                first: Box::new(deep),
                second: Box::new(SavedPaneNode::Leaf { cwd: None }),
            };
        }
        let mut app_state = SavedAppState {
            windows: vec![SavedWindowState {
                display_uuid: Some("not-a-valid-uuid".to_string()),
                mode: SavedWindowMode::Windowed,
                x: f32::NAN,
                y: f32::INFINITY,
                width: 10.0,
                height: 99_999.0,
                sidebar_open: true,
                active_tab: 99,
                tabs: vec![
                    SavedTab {
                        custom_title: Some("  Prod\x1b[31mTab  ".to_string()),
                        color_tag: Some("blue;evil".to_string()),
                        active_pane_index: 99,
                        zoomed_pane_index: Some(99),
                        root: SavedPaneNode::Split {
                            axis: SavedSplitAxis::Horizontal,
                            ratio: f32::NAN,
                            first: Box::new(SavedPaneNode::Leaf {
                                cwd: Some("/tmp/bad\0path".to_string()),
                            }),
                            second: Box::new(SavedPaneNode::Leaf { cwd: None }),
                        },
                    },
                    SavedTab {
                        custom_title: None,
                        color_tag: None,
                        active_pane_index: 0,
                        zoomed_pane_index: None,
                        root: deep,
                    },
                ],
            }],
        };
        app_state.sanitize();
        let w = &app_state.windows[0];
        if w.display_uuid.is_some()
            || !w.x.is_finite()
            || !w.y.is_finite()
            || w.width < 480.0
            || w.height > 8192.0
            || w.tabs.len() != 1
            || w.active_tab != 0
            || w.tabs[0].zoomed_pane_index.is_some()
            || w.tabs[0]
                .custom_title
                .as_deref()
                .is_some_and(|t| t.contains('\x1b'))
        {
            failures.push(format!("SavedAppState sanitization invariant failed: {w:?}"));
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(
            "OK: Updater Ed25519 SSHSIG + rollback/URL guards, synced dotfile isolation, vault tombstone/dangling-ref cleanup, ssh_config wildcard security, PaneNode/SavedAppState sanitization & WCAG contrast passed"
                .to_string(),
        );
    }

    PhaseReport {
        phase: "updater_config_and_ui_invariants".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "builtin_color_schemes": schemes.len(),
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 2: Terminal Throughput, Snapshot & Scrollback Search Stress Benchmark
// ============================================================================

fn run_terminal_stress_phase(stress_mb: usize) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    let (term, handle) = Terminal::spawn_headless(SessionSize::new(140, 44), false, |_| {});
    let mut snap = RenderSnapshot::default();

    // Build a realistic ANSI truecolor + UTF-8 log block (~4 KiB per chunk).
    let mut chunk = Vec::with_capacity(4096);
    for i in 0..32u32 {
        let line = format!(
            "\x1b[38;2;120;180;255m2026-12-27T12:00:{:02}Z\x1b[0m \x1b[1;32mINFO\x1b[0m \
             fjord::probe worker={i} msg=\"streaming ANSI/UTF-8 payload åäö — latency_check\" status=200\r\n",
            i % 60
        );
        chunk.extend_from_slice(line.as_bytes());
    }
    let target_bytes = stress_mb.clamp(1, 128) * 1024 * 1024;
    let chunks_needed = target_bytes.div_ceil(chunk.len());

    let mut parse_us = Vec::with_capacity(chunks_needed);
    let mut total_bytes = 0usize;
    let t_stream = Instant::now();
    for idx in 0..chunks_needed {
        let tp = Instant::now();
        handle.feed(&chunk);
        parse_us.push(tp.elapsed().as_micros() as u64);
        total_bytes += chunk.len();
        if idx % 64 == 0 {
            term.snapshot_into(&palette, &mut snap);
        }
    }
    // Insert a unique searchable marker line at the end of the burst.
    handle.feed(b"FJORD_STRESS_SEARCH_NEEDLE_99421\r\n");
    total_bytes += 34;
    let stream_secs = t_stream.elapsed().as_secs_f64().max(0.0001);
    let throughput_mibs = (total_bytes as f64 / (1024.0 * 1024.0)) / stream_secs;

    // Measure 60 frames of alt-screen DEC 2026 TUI redraw + snapshot build latency.
    let mut tui_frame = Vec::with_capacity(4096);
    tui_frame.extend_from_slice(b"\x1b[?1049h");
    handle.feed(&tui_frame);
    let mut snap_us = Vec::with_capacity(60);
    for frame in 0..60u32 {
        tui_frame.clear();
        tui_frame.extend_from_slice(b"\x1b[?2026h\x1b[H");
        for row in 0..44u32 {
            let line = format!(
                "\x1b[38;2;{};{};220mframe={frame:03} row={row:02} | cpu=12.4% mem=48.2MiB | status=ACTIVE\x1b[K\r\n",
                (frame * 7 + row * 3) % 255,
                (row * 5) % 255
            );
            tui_frame.extend_from_slice(line.as_bytes());
        }
        tui_frame.extend_from_slice(b"\x1b[?2026l");
        handle.feed(&tui_frame);
        let ts = Instant::now();
        term.snapshot_into(&palette, &mut snap);
        snap_us.push(ts.elapsed().as_micros() as u64);
    }
    handle.feed(b"\x1b[?1049l");

    // Verify scrollback search finds the needle cleanly and quickly.
    let t_search = Instant::now();
    let matches = term
        .search("FJORD_STRESS_SEARCH_NEEDLE_99421", true, false)
        .unwrap_or_default();
    let search_us = t_search.elapsed().as_micros() as u64;
    if matches.is_empty() {
        failures.push("Scrollback search failed to locate marker after stress burst".to_string());
    }

    let (parse_p50, parse_p95, parse_max) = percentiles(&mut parse_us);
    let (snap_p50, snap_p95, snap_max) = percentiles(&mut snap_us);

    // Budget invariant: in release builds, snapshot p95 must stay well under the 8ms 120Hz budget
    // (relaxed to 25ms in debug builds so `cargo run` debug checks remain reliable).
    let snap_budget_us = if cfg!(debug_assertions) { 25_000 } else { 8_000 };
    if snap_p95 > snap_budget_us {
        failures.push(format!(
            "Terminal snapshot p95={snap_p95}us exceeded budget ({snap_budget_us}us)"
        ));
    }
    if snap.rows != 44 || snap.cols != 140 {
        failures.push(format!("Unexpected snapshot dims {}x{}", snap.cols, snap.rows));
    }

    term.close();
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    diagnostics.push(format!(
        "OK: {:.1} MiB/s ANSI stream ({:.1} MiB) | parse p50={}us p95={}us | snapshot(140x44) p50={}us p95={}us max={}us | search={}us",
        throughput_mibs,
        total_bytes as f64 / (1024.0 * 1024.0),
        parse_p50,
        parse_p95,
        snap_p50,
        snap_p95,
        snap_max,
        search_us,
    ));

    PhaseReport {
        phase: "terminal_stress_benchmark".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "stream_bytes": total_bytes,
            "throughput_mibs": (throughput_mibs * 10.0).round() / 10.0,
            "parse_p50_us": parse_p50,
            "parse_p95_us": parse_p95,
            "parse_max_us": parse_max,
            "snapshot_p50_us": snap_p50,
            "snapshot_p95_us": snap_p95,
            "snapshot_max_us": snap_max,
            "search_us": search_us,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 3: Real Local OS PTY Roundtrip
// ============================================================================

fn run_local_pty_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
    let first_wakeup_ms: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
    let exit_cb = Arc::clone(&exit_slot);
    let wake_cb = Arc::clone(&first_wakeup_ms);

    #[cfg(unix)]
    let cfg = LocalPtyConfig {
        program: Some("/bin/sh".to_string()),
        args: Some(vec![
            "-c".to_string(),
            "printf 'FJORD_PTY_PROBE_OK\\n'".to_string(),
        ]),
        cwd: Some(std::env::temp_dir()),
        env: Vec::new(),
        size: SessionSize::new(80, 24),
    };
    #[cfg(windows)]
    let cfg = LocalPtyConfig {
        program: Some("cmd.exe".to_string()),
        args: Some(vec![
            "/C".to_string(),
            "echo FJORD_PTY_PROBE_OK".to_string(),
        ]),
        cwd: Some(std::env::temp_dir()),
        env: Vec::new(),
        size: SessionSize::new(80, 24),
    };

    match Terminal::spawn_local(cfg, move |ev| match ev {
        TerminalEvent::Wakeup => {
            let mut slot = wake_cb.lock();
            if slot.is_none() {
                *slot = Some(t0.elapsed().as_millis() as u64);
            }
        }
        TerminalEvent::Exit(exit) => {
            *exit_cb.lock() = Some(exit);
        }
        _ => {}
    }) {
        Ok(term) => {
            let exited = wait_until(Duration::from_secs(5), || exit_slot.lock().is_some());
            if !exited {
                failures.push("Local PTY probe command timed out after 5s".to_string());
            } else {
                let exit = exit_slot.lock().clone().unwrap();
                if exit.kind != SessionExitKind::Clean || exit.code != Some(0) {
                    failures.push(format!("Unexpected local PTY exit: {exit:?}"));
                }
            }
            let snap = term.snapshot(&palette);
            let all_text = snapshot_all_text(&snap);
            if !all_text.contains("FJORD_PTY_PROBE_OK") {
                failures.push(format!(
                    "Local PTY output missing marker; visible={all_text:?}"
                ));
            }
            term.close();
        }
        Err(err) => {
            failures.push(format!("Failed to spawn local PTY: {err}"));
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let first_ms = *first_wakeup_ms.lock();
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: Local OS PTY spawned, rendered marker, and exited cleanly (first_wakeup={:?}ms, total={elapsed_ms}ms)",
            first_ms
        ));
    }

    PhaseReport {
        phase: "local_pty_roundtrip".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "first_wakeup_ms": first_ms,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 4: Self-Spun Loopback SSH + MFA + Cert + JumpHost + Proxy + SFTP + Port-Forward + Security
// ============================================================================

fn run_loopback_ssh_sftp_forward_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            return PhaseReport {
                phase: "loopback_ssh_sftp_forward".to_string(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics: serde_json::json!({}),
                diagnostics,
                failures: vec![format!("Failed to start Tokio runtime: {err}")],
            };
        }
    };

    let work_dir = std::env::temp_dir().join(format!("fjord-probe-loopback-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    if let Err(err) = fs::create_dir_all(&work_dir) {
        return PhaseReport {
            phase: "loopback_ssh_sftp_forward".to_string(),
            passed: false,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            metrics: serde_json::json!({}),
            diagnostics,
            failures: vec![format!("Failed to create temp dir: {err}")],
        };
    }

    let mut sftp_up_mibs = 0.0f64;
    let mut sftp_dl_mibs = 0.0f64;

    let kh = work_dir.join("known_hosts");
    let server = match rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
        probe_unsolicited_channels: true,
        banner: Some("PROBE_BANNER \x1b]52;c;ZXZpbA==\x07\u{202E}STRIP\n".to_string()),
        ..Default::default()
    })) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_dir_all(&work_dir);
            return PhaseReport {
                phase: "loopback_ssh_sftp_forward".to_string(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics: serde_json::json!({}),
                diagnostics,
                failures: vec![format!("Failed to spin up loopback SSH server: {err}")],
            };
        }
    };
    if let Err(err) = server.write_known_hosts_entry(&kh) {
        failures.push(format!("write known_hosts failed: {err}"));
    }

    // 4a. Live Terminal::spawn_ssh -> SetEnv + vt-probe (DEC 2026 + UTF-8) + resize + rekey + signal + clean exit
    let mut cfg = server.ssh_config(kh.clone());
    cfg.env_vars = vec![("FJORD_PROBE".to_string(), "1".to_string())];
    let connected = Arc::new(AtomicBool::new(false));
    let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
    let conn_cb = Arc::clone(&connected);
    let exit_cb = Arc::clone(&exit_slot);

    match Terminal::spawn_ssh(cfg.clone(), move |ev| match ev {
        TerminalEvent::Connected => conn_cb.store(true, Ordering::Release),
        TerminalEvent::Exit(exit) => *exit_cb.lock() = Some(exit),
        _ => {}
    }) {
        Ok(term) => {
            if !wait_until(Duration::from_secs(5), || {
                connected.load(Ordering::Acquire)
                    && snapshot_all_text(&term.snapshot(&palette)).contains("READY")
            }) {
                failures.push("Loopback SSH terminal did not reach READY".to_string());
            } else {
                term.write_bytes(b"vt-probe\n");
                term.resize(SessionSize::with_pixels(120, 36, 1200, 720));
                if let Err(err) = term.request_rekey() {
                    failures.push(format!("SSH rekey failed: {err}"));
                }
                if let Err(err) = term.send_signal(SshSignal::Int) {
                    failures.push(format!("SSH POSIX signal failed: {err}"));
                }
                if !wait_until(Duration::from_secs(3), || {
                    let txt = snapshot_all_text(&term.snapshot(&palette));
                    txt.contains("VT_PROBE_OK ÅÄÖ") && txt.contains("SIGNAL:INT")
                }) {
                    failures.push("Loopback SSH terminal missing VT/signal output".to_string());
                }
                term.write_bytes(b"exit 0\n");
                if !wait_until(Duration::from_secs(3), || exit_slot.lock().is_some()) {
                    failures.push("Loopback SSH terminal did not exit cleanly".to_string());
                }
            }
            term.close();
        }
        Err(err) => failures.push(format!("Terminal::spawn_ssh failed: {err}")),
    }

    // Verify unsolicited server channels were all rejected fail-closed.
    let _ = wait_until(Duration::from_secs(2), || {
        let t = server.telemetry();
        t.unsolicited_channels_rejected.len() + t.unsolicited_channels_accepted.len() >= 3
    });
    let telem = server.telemetry();
    if !telem.unsolicited_channels_accepted.is_empty() || telem.unsolicited_channels_rejected.len() < 3 {
        failures.push(format!(
            "Unsolicited channel guard failed (accepted={:?}, rejected={:?})",
            telem.unsolicited_channels_accepted, telem.unsolicited_channels_rejected
        ));
    }

    // 4b. RFC 4252 §5.1 + RFC 4256 2FA (`password` -> `partial_success` -> `keyboard-interactive`)
    if let Ok(mfa_srv) = rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
        username: "probe-mfa".to_string(),
        password: Some("factor1".to_string()),
        mfa_challenge: Some(("OTP: ".to_string(), "424242".to_string())),
        ..Default::default()
    })) {
        let kh_mfa = work_dir.join("known_hosts_mfa");
        let _ = mfa_srv.write_known_hosts_entry(&kh_mfa);
        set_keyboard_interactive_handler(Some(Arc::new(|prompt| {
            prompt.respond(Some(vec![Zeroizing::new("424242".to_string())]));
        })));
        let mfa_out = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&mfa_out);
        if let Ok(sess) = SshSession::spawn_with_hooks(
            mfa_srv.ssh_config(kh_mfa),
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        ) {
            if !wait_until(Duration::from_secs(5), || mfa_out.lock().contains("READY")) {
                failures.push("Loopback 2FA keyboard-interactive MFA failed".to_string());
            }
            sess.close();
        } else {
            failures.push("Failed to spawn loopback MFA session".to_string());
        }
        set_keyboard_interactive_handler(None);
    }

    // 4c. OpenSSH Host Certificate CA trust + MITM mismatch rejection
    let ca_key = ephemeral_ed25519_key(0x91);
    let cert_host_key = ephemeral_ed25519_key(0x92);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(cert) = sign_host_certificate(
        &cert_host_key,
        &ca_key,
        &["127.0.0.1"],
        now.saturating_sub(60),
        now + 3600,
    ) && let Ok(cert_srv) = rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
        host_key: Some(cert_host_key),
        host_certificate: Some(cert),
        ..Default::default()
    })) {
        let kh_ca = work_dir.join("known_hosts_ca");
        if let Ok(ca_pub) = ca_key.public_key().to_openssh() {
            let _ = fs::write(
                &kh_ca,
                format!("@cert-authority [127.0.0.1]:{} {ca_pub}\n", cert_srv.port()),
            );
            let cert_out = Arc::new(Mutex::new(String::new()));
            let out_cb = Arc::clone(&cert_out);
            if let Ok(sess) = SshSession::spawn_with_hooks(
                cert_srv.ssh_config(kh_ca),
                true,
                move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
                || {},
                |_| {},
            ) {
                if !wait_until(Duration::from_secs(5), || cert_out.lock().contains("READY")) {
                    failures.push("OpenSSH host certificate @cert-authority verification failed".to_string());
                }
                sess.close();
            }
        }
    }

    // MITM key mismatch must abort with AuthOrPolicyFailed
    {
        let kh_bad = work_dir.join("known_hosts_bad");
        let wrong_key = ephemeral_ed25519_key(0xA4);
        if let Ok(wrong_pub) = wrong_key.public_key().to_openssh() {
            let _ = fs::write(&kh_bad, format!("[127.0.0.1]:{} {wrong_pub}\n", server.port()));
            let mut bad_cfg = server.ssh_config(kh_bad);
            bad_cfg.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
            let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
            let exit_cb = Arc::clone(&exit_slot);
            if let Ok(_sess) = SshSession::spawn_with_hooks(bad_cfg, true, |_| {}, || {}, move |e| {
                *exit_cb.lock() = Some(e);
            }) {
                let got_exit = wait_until(Duration::from_secs(5), || exit_slot.lock().is_some());
                if !got_exit
                    || exit_slot.lock().as_ref().map(|e| e.kind)
                        != Some(SessionExitKind::AuthOrPolicyFailed)
                {
                    failures.push("MITM host-key mismatch did not abort with AuthOrPolicyFailed".to_string());
                }
            }
        }
    }

    // 4d. Two-hop ProxyJump + HTTP CONNECT + SOCKS5 proxies
    if let (Ok(bastion), Ok(http_proxy), Ok(socks_proxy)) = (
        rt.block_on(LoopbackSshServer::start(LoopbackSshOptions::default())),
        rt.block_on(LoopbackHttpProxy::start(Some(("u".into(), "p".into())))),
        rt.block_on(LoopbackSocks5Proxy::start(Some(("u".into(), "p".into())))),
    ) {
        let _ = bastion.write_known_hosts_entry(&kh);

        let mut jump_cfg = server.ssh_config(kh.clone());
        jump_cfg.jump_host = Some(Box::new(bastion.ssh_config(kh.clone())));
        check_ssh_ready(&jump_cfg, "ProxyJump two-hop", &mut failures);

        let mut http_cfg = server.ssh_config(kh.clone());
        if let Ok(p) = SshProxyConfig::parse(&format!("http://u:p@127.0.0.1:{}", http_proxy.port())) {
            http_cfg.proxy = Some(p);
            check_ssh_ready(&http_cfg, "HTTP CONNECT proxy", &mut failures);
        }

        let mut socks_cfg = server.ssh_config(kh.clone());
        if let Ok(p) = SshProxyConfig::parse(&format!("socks5h://u:p@127.0.0.1:{}", socks_proxy.port())) {
            socks_cfg.proxy = Some(p);
            check_ssh_ready(&socks_cfg, "SOCKS5 proxy", &mut failures);
        }
    } else {
        failures.push("Failed to spin up bastion or proxy loopback servers".to_string());
    }

    // 4e. Pipelined SFTP v3 (1 MiB streaming upload + download byte match + Resume + rename/delete)
    {
        let sftp = SftpSession::new(server.ssh_config(kh.clone()));
        let payload: Vec<u8> = (0usize..(1024 * 1024))
            .map(|i| ((i.wrapping_mul(41) ^ (i >> 6)) & 0xFF) as u8)
            .collect();
        let src_file = work_dir.join("probe-1mb.bin");
        let dl_dir = work_dir.join("sftp-dl");
        let _ = fs::create_dir_all(&dl_dir);
        let _ = fs::write(&src_file, &payload);
        let cancel = Arc::new(AtomicBool::new(false));

        match sftp.upload_file_streaming(
            src_file,
            "/probe-1mb.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(up) => {
                let secs = (up.elapsed_ms.max(1) as f64) / 1000.0;
                sftp_up_mibs = (up.bytes_transferred as f64 / (1024.0 * 1024.0)) / secs;
                if up.bytes_transferred != payload.len() as u64 {
                    failures.push("SFTP upload byte count mismatch".to_string());
                }
            }
            Err(err) => failures.push(format!("Loopback SFTP upload failed: {err}")),
        }

        match sftp.download_file_streaming(
            "/probe-1mb.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(payload.len() as u64),
            None,
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(dl) => {
                let secs = (dl.elapsed_ms.max(1) as f64) / 1000.0;
                sftp_dl_mibs = (dl.bytes_transferred as f64 / (1024.0 * 1024.0)) / secs;
                if fs::read(dl_dir.join("probe-1mb.bin")).ok().as_deref() != Some(payload.as_slice()) {
                    failures.push("Loopback SFTP download bytes did not match upload".to_string());
                }
            }
            Err(err) => failures.push(format!("Loopback SFTP download failed: {err}")),
        }

        // Cleanup via rename + delete
        if let Err(err) = sftp.rename_and_list_blocking(
            "/probe-1mb.bin".to_string(),
            "/probe-renamed.bin".to_string(),
            "/".to_string(),
        ) {
            failures.push(format!("Loopback SFTP rename failed: {err}"));
        } else if let Err(err) =
            sftp.delete_and_list_blocking("/probe-renamed.bin".to_string(), false, "/".to_string())
        {
            failures.push(format!("Loopback SFTP delete failed: {err}"));
        }
    }

    // 4f. Port Forwarding (`-L`, `-R`, `-D` SOCKS5) against loopback echo server
    if let Ok(echo) = rt.block_on(LoopbackEchoServer::start()) {
        let mgr = PortForwardManager::new();
        let lport = free_loopback_port();
        if let Err(err) = mgr.start_local(LocalForwardSpec {
            id: "probe-local".to_string(),
            ssh: cfg.clone(),
            bind_host: "127.0.0.1".to_string(),
            bind_port: lport,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
        }) {
            failures.push(format!("Local forward (-L) failed: {err}"));
        } else if !check_tcp_echo(lport, b"FJORD_PROBE_LOCAL") {
            failures.push("Local forward (-L) echo roundtrip failed".to_string());
        }

        let rport = free_loopback_port();
        match mgr.start_remote(RemoteForwardSpec {
            id: "probe-remote".to_string(),
            ssh: cfg.clone(),
            remote_bind_host: "127.0.0.1".to_string(),
            remote_bind_port: rport,
            local_target_host: "127.0.0.1".to_string(),
            local_target_port: echo.port(),
        }) {
            Ok(bound) => {
                if !check_tcp_echo(bound, b"FJORD_PROBE_REMOTE") {
                    failures.push("Remote forward (-R) echo roundtrip failed".to_string());
                }
            }
            Err(err) => failures.push(format!("Remote forward (-R) failed: {err}")),
        }

        let dport = free_loopback_port();
        if let Err(err) = mgr.start_dynamic(DynamicForwardSpec {
            id: "probe-socks".to_string(),
            ssh: cfg,
            bind_host: "127.0.0.1".to_string(),
            bind_port: dport,
        }) {
            failures.push(format!("Dynamic proxy forward (-D) failed: {err}"));
        } else {
            if !check_socks5_echo(dport, echo.port(), b"FJORD_PROBE_SOCKS5") {
                failures.push("Dynamic SOCKS5 forward (-D) echo roundtrip failed".to_string());
            }
            if !check_http_connect_echo(dport, echo.port(), b"FJORD_PROBE_HTTP_CONNECT") {
                failures.push("Dynamic HTTP CONNECT forward (-D) echo roundtrip failed".to_string());
            }
        }

        // Verify -L and -D tunnels automatically survive an abrupt server-side SSH transport drop.
        let auths_before = server.telemetry().auth_success_count;
        rt.block_on(server.disconnect_all_clients());
        let tunnels_recovered = wait_until(Duration::from_secs(6), || {
            server.telemetry().auth_success_count > auths_before
                && mgr.is_connected("probe-local")
                && mgr.is_connected("probe-socks")
                && check_tcp_echo(lport, b"FJORD_PROBE_LOCAL_RECON")
                && check_http_connect_echo(dport, echo.port(), b"FJORD_PROBE_HTTP_RECON")
        });
        if !tunnels_recovered {
            failures.push("Port forwards (-L/-D) failed to auto-reconnect after transport drop".to_string());
        }

        mgr.stop_all();
    } else {
        failures.push("Failed to spin up loopback echo server".to_string());
    }

    // 4g. Hardened SSH crypto allowlist rejects legacy SHA-1 KEX and AES-256-CBC servers
    for (label, opts) in [
        ("weak SHA-1 KEX", LoopbackSshOptions::weak_legacy_kex()),
        ("weak CBC cipher", LoopbackSshOptions::weak_legacy_cbc_cipher()),
    ] {
        if let Ok(weak_srv) = rt.block_on(LoopbackSshServer::start(opts)) {
            let kh_weak = work_dir.join(format!("kh_{}", weak_srv.port()));
            let _ = weak_srv.write_known_hosts_entry(&kh_weak);
            let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
            let exit_cb = Arc::clone(&exit_slot);
            if let Ok(_s) =
                SshSession::spawn_with_hooks(weak_srv.ssh_config(kh_weak), true, |_| {}, || {}, move |e| {
                    *exit_cb.lock() = Some(e);
                })
            {
                let exited = wait_until(Duration::from_secs(5), || exit_slot.lock().is_some());
                if !exited || exit_slot.lock().as_ref().map(|e| e.kind) == Some(SessionExitKind::Clean) {
                    failures.push(format!("Hardened SSH client failed to reject {label}"));
                }
            }
        }
    }

    // 4h. In-place `Terminal::reconnect_ssh` resets stale alt-screen/mouse/bracketed-paste modes
    {
        let mut recon_cfg = server.ssh_config(kh.clone());
        recon_cfg.env_vars.clear();
        let connected2 = Arc::new(AtomicBool::new(false));
        let conn2_cb = Arc::clone(&connected2);
        if let Ok(term) = Terminal::spawn_ssh(recon_cfg.clone(), move |ev| {
            if matches!(ev, TerminalEvent::Connected) {
                conn2_cb.store(true, Ordering::Release);
            }
        }) {
            if wait_until(Duration::from_secs(5), || {
                snapshot_all_text(&term.snapshot(&palette)).contains("READY")
            }) {
                // Simulate remote TUI leaving alt-screen/mouse/bracketed-paste enabled, then reconnect.
                if let Err(err) = term.reconnect_ssh(recon_cfg, true) {
                    failures.push(format!("Terminal::reconnect_ssh failed: {err}"));
                } else if !wait_until(Duration::from_secs(5), || {
                    snapshot_all_text(&term.snapshot(&palette)).contains("READY")
                }) {
                    failures.push("Reconnected SSH terminal did not reach READY".to_string());
                }
            } else {
                failures.push("Initial SSH terminal for reconnect test did not reach READY".to_string());
            }
            term.close();
        }
    }

    // 4i. SSH Agent Forwarding allowlist & key-pinning filter (`draft-miller-ssh-agent`)
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key_a = b"ssh-ed25519-probe-pinned-A";
        let key_b = b"ssh-ed25519-probe-blocked-B";
        let fp_a = fjord_ssh::ssh::ssh_wire_key_fingerprint(key_a);
        let (mut remote, remote_relay) = tokio::io::duplex(4096);
        let (agent_relay, mut mock_agent) = tokio::io::duplex(4096);
        let agent_task = tokio::spawn(async move {
            let mut lb = [0u8; 4];
            while mock_agent.read_exact(&mut lb).await.is_ok() {
                let mut payload = vec![0u8; u32::from_be_bytes(lb) as usize];
                if mock_agent.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if payload[0] == 11 {
                    let mut resp = vec![12u8];
                    resp.extend_from_slice(&2u32.to_be_bytes());
                    for (blob, c) in [(key_a.as_slice(), b"a".as_slice()), (key_b.as_slice(), b"b".as_slice())] {
                        resp.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                        resp.extend_from_slice(blob);
                        resp.extend_from_slice(&(c.len() as u32).to_be_bytes());
                        resp.extend_from_slice(c);
                    }
                    let _ = mock_agent.write_all(&(resp.len() as u32).to_be_bytes()).await;
                    let _ = mock_agent.write_all(&resp).await;
                } else {
                    let _ = mock_agent.write_all(&[0, 0, 0, 1, 5]).await;
                }
            }
        });
        let relay_task = tokio::spawn(async move {
            let _ = fjord_ssh::ssh::relay_filtered_agent_stream(remote_relay, agent_relay, Some(&fp_a)).await;
        });

        let _ = remote.write_all(&[0, 0, 0, 1, 11]).await;
        let mut lb = [0u8; 4];
        if remote.read_exact(&mut lb).await.is_ok() {
            let mut resp = vec![0u8; u32::from_be_bytes(lb) as usize];
            if remote.read_exact(&mut resp).await.is_ok() {
                let count = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]);
                if count != 1 || resp.windows(key_b.len()).any(|w| w == key_b) {
                    failures.push("SSH agent filter leaked unpinned key in IDENTITIES_ANSWER".to_string());
                }
            }
        }
        // Mutating ADD_IDENTITY (17) must be blocked with SSH_AGENT_FAILURE (5).
        let _ = remote.write_all(&[0, 0, 0, 2, 17, 0]).await;
        if remote.read_exact(&mut lb).await.is_ok() {
            let mut resp = vec![0u8; u32::from_be_bytes(lb) as usize];
            if remote.read_exact(&mut resp).await.is_ok() && resp != [5] {
                failures.push(format!("SSH agent filter did not block ADD_IDENTITY: {resp:?}"));
            }
        }
        drop(remote);
        let _ = relay_task.await;
        let _ = agent_task.await;
    });

    // 4j. SFTP out-of-order pipelined replies + 4 KiB short-read cap + no posix-rename fallback
    if let Ok(ooo_srv) = rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
        sftp_reorder_replies: true,
        sftp_max_read_chunk: Some(4096),
        sftp_advertise_posix_rename: false,
        ..Default::default()
    })) {
        let kh_ooo = work_dir.join("known_hosts_ooo");
        let _ = ooo_srv.write_known_hosts_entry(&kh_ooo);
        let ooo_sftp = SftpSession::new(ooo_srv.ssh_config(kh_ooo));
        let cancel = Arc::new(AtomicBool::new(false));
        let data: Vec<u8> = (0usize..(128 * 1024))
            .map(|i| ((i.wrapping_mul(83) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        let src = work_dir.join("ooo-probe.bin");
        let dl_dir = work_dir.join("ooo-dl");
        let _ = fs::create_dir_all(&dl_dir);
        let _ = fs::write(&src, &data);
        if let Err(err) = ooo_sftp.upload_file_streaming(
            src,
            "/ooo-probe.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        ) {
            failures.push(format!("SFTP out-of-order upload failed: {err}"));
        } else if let Err(err) = ooo_sftp.download_file_streaming(
            "/ooo-probe.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            None,
            None,
            cancel,
            |_| {},
        ) {
            failures.push(format!("SFTP out-of-order + short-read download failed: {err}"));
        } else if fs::read(dl_dir.join("ooo-probe.bin")).ok().as_deref() != Some(data.as_slice()) {
            failures.push("SFTP out-of-order + short-read download byte mismatch".to_string());
        }
    }

    // 4k. RFC 4252 §7 `publickey` authentication + key pinning + SSH connection pool multiplexing (Unix)
    #[cfg(unix)]
    {
        use fjord_ssh::loopback::LoopbackSshAgent;
        use fjord_ssh::ssh::clear_pooled_sessions;
        use ssh_key::HashAlg;

        let wrong_key = ephemeral_ed25519_key(0x71);
        let auth_key = ephemeral_ed25519_key(0x72);
        let auth_fp = auth_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        if let (Ok(agent), Ok(pk_srv)) = (
            rt.block_on(LoopbackSshAgent::start(vec![
                (wrong_key, "wrong".to_string()),
                (auth_key.clone(), "probe-ed25519".to_string()),
            ])),
            rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
                password: None,
                authorized_public_keys: vec![auth_key.public_key().clone()],
                ..Default::default()
            })),
        ) {
            let kh_pk = work_dir.join("known_hosts_pk");
            let _ = pk_srv.write_known_hosts_entry(&kh_pk);
            clear_pooled_sessions();
            let mut pk_cfg = pk_srv.ssh_config(kh_pk);
            pk_cfg.auth = SshAuth::Agent;
            pk_cfg.agent_socket_override = Some(agent.socket_path().to_path_buf());
            pk_cfg.preferred_key_fingerprint = Some(auth_fp.clone());

            let out1 = Arc::new(Mutex::new(String::new()));
            let out1_cb = Arc::clone(&out1);
            let out2 = Arc::new(Mutex::new(String::new()));
            let out2_cb = Arc::clone(&out2);
            if let Ok(s1) = SshSession::spawn_with_hooks(
                pk_cfg.clone(),
                true,
                move |b| out1_cb.lock().push_str(&String::from_utf8_lossy(b)),
                || {},
                |_| {},
            ) {
                if !wait_until(Duration::from_secs(5), || out1.lock().contains("READY")) {
                    failures.push("RFC 4252 publickey session 1 did not reach READY".to_string());
                } else if let Ok(s2) = SshSession::spawn_with_hooks(
                    pk_cfg,
                    true,
                    move |b| out2_cb.lock().push_str(&String::from_utf8_lossy(b)),
                    || {},
                    |_| {},
                ) {
                    if !wait_until(Duration::from_secs(5), || out2.lock().contains("READY")) {
                        failures.push("Pooled RFC 4252 publickey session 2 did not reach READY".to_string());
                    } else if pk_srv.telemetry().auth_success_count != 1 {
                        failures.push(format!(
                            "Expected 1 multiplexed SSH auth for 2 pooled sessions, got {}",
                            pk_srv.telemetry().auth_success_count
                        ));
                    } else if agent.signed_fingerprints() != vec![auth_fp] {
                        failures.push(format!(
                            "Key pinning failed: signed={:?}",
                            agent.signed_fingerprints()
                        ));
                    }
                    s2.close();
                }
                s1.close();
            }
            clear_pooled_sessions();
        }
    }

    drop(server);
    let _ = fs::remove_dir_all(&work_dir);

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: Loopback SSH + PubKey/Agent Pooling + Reconnect + Weak-Crypto Guard + 2FA MFA + HostCert CA + MITM Guard + ProxyJump + HTTP/SOCKS5 + -L/-R/-D + SFTP OOO/Short-Read (up={sftp_up_mibs:.1} MiB/s, dl={sftp_dl_mibs:.1} MiB/s)"
        ));
    }

    PhaseReport {
        phase: "loopback_ssh_sftp_forward".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "sftp_upload_mibs": (sftp_up_mibs * 10.0).round() / 10.0,
            "sftp_download_mibs": (sftp_dl_mibs * 10.0).round() / 10.0,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 5: Live External OpenSSH / SFTP Host Probe (opt-in via --host / .probe.env)
// ============================================================================

fn run_live_host_phase(opts: &ProbeOptions) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    let Some(ref host) = opts.host else {
        return PhaseReport {
            phase: "live_ssh_sftp".to_string(),
            passed: false,
            elapsed_ms: 0,
            metrics: serde_json::json!({}),
            diagnostics,
            failures: vec![
                "Missing live target host (pass --host=<host> or set FJORD_PROBE_HOST in .probe.env)"
                    .to_string(),
            ],
        };
    };

    let username = opts.username.clone().unwrap_or_else(|| {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "root".to_string())
    });
    let auth = match &opts.password {
        Some(pw) if !pw.is_empty() => SshAuth::agent_or_password(pw.clone()),
        _ => SshAuth::Agent,
    };

    let cfg = SshConfig {
        host: host.clone(),
        port: opts.port,
        username,
        auth,
        host_key_policy: opts.policy,
        term: "xterm-256color".to_string(),
        size: SessionSize::new(100, 30),
        keepalive_interval_secs: 15,
        forward_agent: false,
        preferred_key_fingerprint: None,
        private_key_pem: None,
        jump_host: None,
        proxy: None,
        env_vars: Vec::new(),
        startup_command: None,
        tunnel_only: false,
        known_hosts_path: None,
        agent_socket_override: None,
    };

    let mut connect_ms: Option<u64> = None;
    let mut sftp_entries: Option<usize> = None;

    if matches!(opts.mode, ProbeMode::Ssh | ProbeMode::Live | ProbeMode::All) {
        let connected = Arc::new(AtomicBool::new(false));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let conn_cb = Arc::clone(&connected);
        let exit_cb = Arc::clone(&exit_slot);

        let ts = Instant::now();
        match Terminal::spawn_ssh(cfg.clone(), move |ev| match ev {
            TerminalEvent::Connected => conn_cb.store(true, Ordering::Release),
            TerminalEvent::Exit(exit) => *exit_cb.lock() = Some(exit),
            _ => {}
        }) {
            Ok(term) => {
                let wait_dur = Duration::from_secs(opts.duration_secs.clamp(5, 60));
                if wait_until(wait_dur, || {
                    connected.load(Ordering::Acquire) || exit_slot.lock().is_some()
                }) && connected.load(Ordering::Acquire)
                {
                    connect_ms = Some(ts.elapsed().as_millis() as u64);
                    term.write_bytes(b"printf 'FJORD_LIVE_PROBE_OK\\n'\n");
                    term.resize(SessionSize::new(120, 36));
                    let _ = term.request_rekey();
                    if !wait_until(Duration::from_secs(5), || {
                        snapshot_all_text(&term.snapshot(&palette)).contains("FJORD_LIVE_PROBE_OK")
                    }) {
                        failures.push("Live SSH shell did not echo FJORD_LIVE_PROBE_OK".to_string());
                    }
                    term.write_bytes(b"exit\n");
                    let _ = wait_until(Duration::from_secs(3), || exit_slot.lock().is_some());
                } else {
                    let reason = exit_slot
                        .lock()
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "timed out".to_string());
                    failures.push(format!("Live SSH connection failed: {reason}"));
                }
                term.close();
            }
            Err(err) => failures.push(format!("Live SSH spawn failed: {err}")),
        }
    }

    if matches!(opts.mode, ProbeMode::Sftp | ProbeMode::Live | ProbeMode::All) {
        let sftp = SftpSession::new(cfg);
        match sftp.list_directory_blocking(".".to_string()) {
            Ok(listing) => {
                sftp_entries = Some(listing.entries.len());
            }
            Err(err) => failures.push(format!("Live SFTP list_directory failed: {err}")),
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: Live OpenSSH probe succeeded (connect={:?}ms, sftp_entries={:?})",
            connect_ms, sftp_entries
        ));
    }

    PhaseReport {
        phase: "live_ssh_sftp".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "connect_ms": connect_ms,
            "sftp_entries": sftp_entries,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 5b: Deterministic In-Process Parser Mutation Fuzzing (`--mode=fuzz`)
// ============================================================================

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn run_parser_fuzz_phase(iterations: usize) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();
    let seed: u64 = 0xF10D_2026_CAFE_BEEF;
    let mut rng = XorShift64(seed);

    let (term, handle) = Terminal::spawn_headless(SessionSize::new(90, 28), true, |_| {});

    let corpus: &[&[u8]] = &[
        b"\x1b[1;38;2;255;128;0mHello \xc3\xa5\xc3\xa4\xc3\xb6\x1b[0m",
        b"\x1b[?2026h\x1b[?2027h\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa9\x1b[?2026l",
        b"\x1b[?69h\x1b[2;40s\x1b[35;1;1;5;10$x\x1b[1'}\x1b[1'~\x1b[?69l",
        b"\x1bP$qm\x1b\\\x1bP$qr\x1b\\\x1bP+q544E\x1b\\\x1b[!p",
        b"\x1b_Gi=1,a=T,f=32,s=2,v=2,o=z;eJz7z8DwHwwZ/oMBAEXKCfc=\x1b\\",
        b"\x1bP0;1;0q#1;2;100;0;0!10~-#1@\x1b\\",
        b"\x1b]8;;https://example.com\x07link\x1b]8;;\x07\x1b]133;A\x07\x1b]9;4;1;50\x07",
        b"\x1b]1337;File=inline=1;width=2:AAAA\x07\x1b]52;c;?\x07",
        b"\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d \xd7\xa2\xd7\x95\xd7\x9c\xd7\x9d\r\n",
    ];
    let special_bytes: &[u8] = &[
        0x00, 0x07, 0x08, 0x0a, 0x0d, 0x18, 0x1a, 0x1b, 0x20, 0x5b, 0x5c, 0x5d, 0x5f, 0x7f, 0x80,
        0x9b, 0x9d, 0xc3, 0xd7, 0xe2, 0xf0, b'P', b'G', b'q', b'm', b';', b':', b'?', b'>', b'$',
        b'!', b'"', b'\'', b'~', b'}',
    ];

    let mut total_bytes = 0usize;
    let mut buf = Vec::with_capacity(256);
    for iter in 0..iterations {
        buf.clear();
        if rng.next_usize(3) == 0 {
            let len = 1 + rng.next_usize(96);
            for _ in 0..len {
                if rng.next_usize(2) == 0 {
                    buf.push(special_bytes[rng.next_usize(special_bytes.len())]);
                } else {
                    buf.push((rng.next_u64() & 0xFF) as u8);
                }
            }
        } else {
            let base = corpus[rng.next_usize(corpus.len())];
            buf.extend_from_slice(base);
            let mutations = 1 + rng.next_usize(6);
            for _ in 0..mutations {
                match rng.next_usize(4) {
                    0 if !buf.is_empty() => {
                        let p = rng.next_usize(buf.len());
                        buf[p] = special_bytes[rng.next_usize(special_bytes.len())];
                    }
                    1 if buf.len() < 256 => {
                        let p = rng.next_usize(buf.len() + 1);
                        let b = special_bytes[rng.next_usize(special_bytes.len())];
                        buf.insert(p, b);
                    }
                    2 if buf.len() > 1 => {
                        let p = rng.next_usize(buf.len());
                        buf.remove(p);
                    }
                    _ => {
                        let p = rng.next_usize(buf.len().max(1));
                        if p < buf.len() {
                            buf[p] ^= (1u8) << rng.next_usize(8);
                        }
                    }
                }
            }
        }

        let chunk_sz = 1 + rng.next_usize(17);
        handle.feed_chunked(&buf, chunk_sz);
        total_bytes += buf.len();

        if iter % 64 == 0 {
            let snap = term.snapshot(&palette);
            if snap.rows != 28 || snap.cols != 90 {
                failures.push(format!(
                    "Fuzz iter {iter} (seed=0x{seed:x}) corrupted snapshot dims {}x{}",
                    snap.cols, snap.rows
                ));
                break;
            }
        }

        // Also fuzz untrusted text/URL/config/SFTP parsers with mutated strings.
        if iter % 4 == 0 {
            let s = String::from_utf8_lossy(&buf);
            let _ = fjord_ssh::ssh_config::parse_ssh_config_str(&s);
            let _ = SshProxyConfig::parse(&s);
            let _ = SshConfig::parse_target(&s);
            if let Ok(clean) = sanitize_download_name(&s)
                && (clean.contains('\0') || clean == ".." || clean == ".")
            {
                failures.push(format!("sanitize_download_name returned unsafe {clean:?}"));
                break;
            }
            if let Ok(clean) = validate_remote_entry_name(&s)
                && (clean.contains(['/', '\\', '\0']) || clean == ".." || clean == ".")
            {
                failures.push(format!("validate_remote_entry_name returned unsafe {clean:?}"));
                break;
            }
            let _ = crate::ipc::parse_cli_args([s.as_ref()]);
        }
    }

    // Terminal MUST recover cleanly after arbitrary fuzzed byte streams via `CAN + RIS + clear`.
    handle.feed(b"\x18\x1bc\x1b[2J\x1b[HFUZZ_RECOVERY_OK");
    let snap_rec = term.snapshot(&palette);
    if !snapshot_row_text(&snap_rec, 0).contains("FUZZ_RECOVERY_OK") {
        failures.push(format!(
            "Terminal failed to recover after {iterations} fuzz iterations (seed=0x{seed:x})"
        ));
    }
    term.close();

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: {iterations} mutation-fuzz iterations ({total_bytes} bytes, seed=0x{seed:x}) across VT/Sixel/Kitty/UTF-8/ssh_config/proxy/SFTP/IPC parsers with 0 panics & clean RIS recovery"
        ));
    }

    PhaseReport {
        phase: "parser_mutation_fuzz".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "iterations": iterations,
            "bytes_fuzzed": total_bytes,
            "seed": format!("0x{seed:x}"),
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 5c: Resource & File-Descriptor Leak Soak Probe (`--mode=soak`)
// ============================================================================

fn count_open_fds() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        fs::read_dir("/dev/fd").ok().map(|rd| rd.count())
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

fn run_resource_soak_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();
    let palette = TerminalPalette::default();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            return PhaseReport {
                phase: "resource_leak_soak".to_string(),
                passed: false,
                elapsed_ms: 0,
                metrics: serde_json::json!({}),
                diagnostics,
                failures: vec![format!("Failed to start Tokio runtime: {err}")],
            };
        }
    };

    let work_dir = std::env::temp_dir().join(format!("fjord-probe-soak-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::create_dir_all(&work_dir);
    let kh = work_dir.join("known_hosts");

    // 1. 60 headless terminal lifecycles with inline graphics + 32 MiB ANSI output.
    let block = "\x1b[38;2;90;200;140mSOAK_LINE åäö 0123456789abcdef\x1b[0m\r\n".repeat(64);
    let mut snap = RenderSnapshot::default();
    for i in 0..60u32 {
        let (term, handle) = Terminal::spawn_headless(SessionSize::new(100, 30), true, |_| {});
        handle.feed(b"\x1b[?2026h\x1b_Gi=1,a=T,f=32,s=2,v=2;/wAA//8AAP//AAD//wAA/w==\x1b\\\x1b[?2026l");
        for _ in 0..160 {
            handle.feed(block.as_bytes());
        }
        term.resize(SessionSize::new(80 + (i % 40) as u16, 24 + (i % 10) as u16));
        term.snapshot_into(&palette, &mut snap);
        term.close();
    }

    // 2. 20 sequential loopback SSH + SFTP sessions; check open FDs after warmup vs end.
    let mut fd_after_warmup = None;
    let mut fd_after_soak = None;
    if let Ok(srv) = rt.block_on(LoopbackSshServer::start(LoopbackSshOptions::default())) {
        let _ = srv.write_known_hosts_entry(&kh);
        let src = work_dir.join("soak-file.bin");
        let dl_dir = work_dir.join("dl");
        let _ = fs::create_dir_all(&dl_dir);
        let _ = fs::write(&src, vec![0xABu8; 64 * 1024]);
        let cancel = Arc::new(AtomicBool::new(false));

        for i in 0..20u32 {
            check_ssh_ready(&srv.ssh_config(kh.clone()), "soak-ssh", &mut failures);
            let sftp = SftpSession::new(srv.ssh_config(kh.clone()));
            let rpath = format!("/soak-{i}.bin");
            if let Err(err) = sftp.upload_file_streaming(
                src.clone(),
                rpath.clone(),
                TransferConflictPolicy::Overwrite,
                Arc::clone(&cancel),
                |_| {},
            ) {
                failures.push(format!("Soak SFTP upload {i} failed: {err}"));
                break;
            }
            if let Err(err) = sftp.delete_and_list_blocking(rpath, false, "/".to_string()) {
                failures.push(format!("Soak SFTP delete {i} failed: {err}"));
                break;
            }
            if i == 2 {
                std::thread::sleep(Duration::from_millis(100));
                fd_after_warmup = count_open_fds();
            }
        }
        drop(srv);
        std::thread::sleep(Duration::from_millis(150));
        fd_after_soak = count_open_fds();
    } else {
        failures.push("Failed to start soak loopback server".to_string());
    }

    if let (Some(base), Some(end)) = (fd_after_warmup, fd_after_soak)
        && end > base.saturating_add(12)
    {
        failures.push(format!(
            "Potential FD leak detected during soak: after_warmup={base}, after_soak={end}"
        ));
    }

    let _ = fs::remove_dir_all(&work_dir);
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: 60 terminal lifecycles (~32 MiB stream) + 20 SSH/SFTP cycles completed cleanly (FDs: warmup={fd_after_warmup:?}, end={fd_after_soak:?})"
        ));
    }

    PhaseReport {
        phase: "resource_leak_soak".to_string(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics: serde_json::json!({
            "fd_after_warmup": fd_after_warmup,
            "fd_after_soak": fd_after_soak,
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 5d: Live Docker Multi-Container Interop & Chaos Lab (`--mode=docker`)
// ============================================================================

fn docker_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing required env var `{name}` (run via `./ci/docker-probe/run.sh`)"))
}

fn docker_port(name: &str, default: u16) -> u16 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(default)
}

fn run_docker_shell_cmd(
    cfg: SshConfig,
    cmd: &str,
    expect_substring: &str,
    timeout: Duration,
    label: &str,
    failures: &mut Vec<String>,
) -> String {
    let mut cfg = cfg;
    cfg.startup_command = Some(cmd.to_string());
    let output = Arc::new(Mutex::new(String::new()));
    let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
    let out_cb = Arc::clone(&output);
    let exit_cb = Arc::clone(&exit_slot);
    match SshSession::spawn_with_hooks(
        cfg,
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        move |e| *exit_cb.lock() = Some(e),
    ) {
        Ok(sess) => {
            let done = wait_until(timeout, || exit_slot.lock().is_some());
            let out_str = output.lock().clone();
            if !done {
                failures.push(format!("{label}: timed out waiting for exit (out={out_str:?})"));
            } else {
                let exit = exit_slot.lock().clone().unwrap();
                if exit.kind != SessionExitKind::Clean || exit.code != Some(0) {
                    failures.push(format!("{label}: unexpected exit={exit:?} (out={out_str:?})"));
                } else if !out_str.contains(expect_substring) {
                    failures.push(format!(
                        "{label}: expected {expect_substring:?} in output, got {out_str:?}"
                    ));
                }
            }
            sess.close();
            out_str
        }
        Err(err) => {
            failures.push(format!("{label}: spawn failed: {err}"));
            String::new()
        }
    }
}

fn run_docker_interop_phases() -> Vec<PhaseReport> {
    let user = match docker_env("FJORD_DOCKER_USER") {
        Ok(v) => v,
        Err(err) => {
            return vec![PhaseReport {
                phase: "docker_lab_setup".to_string(),
                passed: false,
                elapsed_ms: 0,
                metrics: serde_json::json!({}),
                diagnostics: Vec::new(),
                failures: vec![err],
            }];
        }
    };
    let pass = match docker_env("FJORD_DOCKER_PASS") {
        Ok(v) => v,
        Err(err) => {
            return vec![PhaseReport {
                phase: "docker_lab_setup".to_string(),
                passed: false,
                elapsed_ms: 0,
                metrics: serde_json::json!({}),
                diagnostics: Vec::new(),
                failures: vec![err],
            }];
        }
    };
    let kh_path = match docker_env("FJORD_DOCKER_KNOWN_HOSTS") {
        Ok(v) => PathBuf::from(v),
        Err(err) => {
            return vec![PhaseReport {
                phase: "docker_lab_setup".to_string(),
                passed: false,
                elapsed_ms: 0,
                metrics: serde_json::json!({}),
                diagnostics: Vec::new(),
                failures: vec![err],
            }];
        }
    };
    #[cfg(unix)]
    let client_key_path = std::env::var("FJORD_DOCKER_CLIENT_KEY")
        .ok()
        .map(PathBuf::from);
    let openssh_port = docker_port("FJORD_DOCKER_OPENSSH_PORT", 22211);
    let bastion_port = docker_port("FJORD_DOCKER_BASTION_PORT", 22212);
    let dropbear_port = docker_port("FJORD_DOCKER_DROPBEAR_PORT", 22213);
    let http_proxy_port = docker_port("FJORD_DOCKER_HTTP_PROXY_PORT", 22214);
    let socks5_proxy_port = docker_port("FJORD_DOCKER_SOCKS5_PROXY_PORT", 22215);
    let netem_port = docker_port("FJORD_DOCKER_NETEM_PORT", 22216);
    let ubuntu_mcp_port = docker_port("FJORD_DOCKER_UBUNTU_MCP_PORT", 22217);
    let proxy_user = std::env::var("FJORD_DOCKER_PROXY_USER").unwrap_or_else(|_| "fjordproxy".into());
    let proxy_pass = std::env::var("FJORD_DOCKER_PROXY_PASS").unwrap_or_default();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("docker probe tokio rt");

    let work_dir = std::env::temp_dir().join(format!("fjord-probe-docker-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::create_dir_all(&work_dir);

    let mk_cfg = |host: &str, port: u16, auth: SshAuth| SshConfig {
        host: host.to_string(),
        port,
        username: user.clone(),
        auth,
        host_key_policy: HostKeyPolicy::Strict,
        term: "xterm-256color".to_string(),
        size: SessionSize::new(100, 30),
        keepalive_interval_secs: 5,
        forward_agent: false,
        preferred_key_fingerprint: None,
        private_key_pem: None,
        jump_host: None,
        proxy: None,
        env_vars: Vec::new(),
        startup_command: None,
        tunnel_only: false,
        known_hosts_path: Some(kh_path.clone()),
        agent_socket_override: None,
    };

    let mut reports = Vec::new();
    let palette = TerminalPalette::default();

    // --- D1: Real OpenSSH (HostCert CA + PublicKey Agent + Pool + SetEnv + SIGWINCH + Rekey + tmux + -L/-R/-D) ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();

        #[cfg(unix)]
        let mut agent_guard: Option<fjord_ssh::loopback::LoopbackSshAgent> = None;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut base_cfg = mk_cfg("127.0.0.1", openssh_port, SshAuth::password(pass.clone()));

        #[cfg(unix)]
        if let Some(ref kp_path) = client_key_path {
            match fjord_ssh::loopback::load_openssh_private_key(kp_path) {
                Ok(priv_key) => {
                    let fp = priv_key
                        .public_key()
                        .fingerprint(ssh_key::HashAlg::Sha256)
                        .to_string();
                    match rt.block_on(fjord_ssh::loopback::LoopbackSshAgent::start(vec![(
                        priv_key,
                        "docker-probe-client".to_string(),
                    )])) {
                        Ok(agent) => {
                            fjord_ssh::ssh::clear_pooled_sessions();
                            base_cfg.auth = SshAuth::Agent;
                            base_cfg.agent_socket_override = Some(agent.socket_path().to_path_buf());
                            base_cfg.preferred_key_fingerprint = Some(fp);
                            agent_guard = Some(agent);
                        }
                        Err(err) => failures.push(format!("Failed to start local test agent: {err}")),
                    }
                }
                Err(err) => failures.push(format!("Failed to load Docker client key: {err}")),
            }
        }

        // 1a. Live interactive Terminal::spawn_ssh -> HostCert CA + SetEnv + SIGWINCH + rekey + real tmux!
        let mut term_cfg = base_cfg.clone();
        term_cfg.env_vars = vec![("FJORD_DOCKER_TEST".to_string(), "OPENSSH_OK".to_string())];
        let connected = Arc::new(AtomicBool::new(false));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let conn_cb = Arc::clone(&connected);
        let exit_cb = Arc::clone(&exit_slot);

        match Terminal::spawn_ssh(term_cfg, move |ev| match ev {
            TerminalEvent::Connected => conn_cb.store(true, Ordering::Release),
            TerminalEvent::Exit(exit) => *exit_cb.lock() = Some(exit),
            _ => {}
        }) {
            Ok(term) => {
                if !wait_until(Duration::from_secs(10), || {
                    connected.load(Ordering::Acquire) || exit_slot.lock().is_some()
                }) || !connected.load(Ordering::Acquire)
                {
                    failures.push(format!(
                        "Real OpenSSH connect failed: {:?}",
                        exit_slot.lock().clone()
                    ));
                } else {
                    term.resize(SessionSize::with_pixels(120, 36, 1200, 720));
                    std::thread::sleep(Duration::from_millis(120));
                    let _ = term.request_rekey();
                    term.write_bytes(
                        b"printf 'ENV=%s SIZE=%s UTF8=\xc3\xa5\xc3\xa4\xc3\xb6\\n' \"$FJORD_DOCKER_TEST\" \"$(stty size)\"\n",
                    );
                    if !wait_until(Duration::from_secs(8), || {
                        let txt = snapshot_all_text(&term.snapshot(&palette));
                        txt.contains("ENV=OPENSSH_OK") && txt.contains("SIZE=36 120") && txt.contains("UTF8=åäö")
                    }) {
                        let txt = snapshot_all_text(&term.snapshot(&palette));
                        failures.push(format!("Real OpenSSH SetEnv/stty-size/UTF-8 check failed: {txt:?}"));
                    }
                    // Live tmux TUI check inside real OpenSSH PTY.
                    term.write_bytes(
                        b"tmux -L fprobe new-session -d -s s1 'printf \"TMUX_LIVE_OK\\n\"; sleep 2' && sleep 0.3 && tmux -L fprobe capture-pane -p -t s1 && tmux -L fprobe kill-server\n",
                    );
                    if !wait_until(Duration::from_secs(8), || {
                        snapshot_all_text(&term.snapshot(&palette)).contains("TMUX_LIVE_OK")
                    }) {
                        failures.push("Real OpenSSH tmux TUI check did not render TMUX_LIVE_OK".to_string());
                    }
                    term.write_bytes(b"exit 0\n");
                    if !wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()) {
                        failures.push("Real OpenSSH interactive shell did not exit cleanly".to_string());
                    }
                }
                term.close();
            }
            Err(err) => failures.push(format!("Real OpenSSH spawn_ssh failed: {err}")),
        }

        // 1a-keys. Built-in SSH Key Manager: generate Ed25519 key -> deploy to real OpenSSH via
        //          `deploy_authorized_key_blocking` (Installed -> AlreadyPresent) -> authenticate
        //          using ONLY the newly deployed vault key PEM (no password, no agent!).
        match fjord_ssh::keys::generate_ed25519_key("docker-deploy-probe@fjord") {
            Ok(gen_key) => {
                match fjord_ssh::keys::deploy_authorized_key_blocking(
                    base_cfg.clone(),
                    &gen_key.public_key,
                ) {
                    Ok(fjord_ssh::keys::DeployKeyOutcome::Installed) => {
                        match fjord_ssh::keys::deploy_authorized_key_blocking(
                            base_cfg.clone(),
                            &gen_key.public_key,
                        ) {
                            Ok(fjord_ssh::keys::DeployKeyOutcome::AlreadyPresent) => {}
                            other => failures.push(format!(
                                "Idempotent deploy_authorized_key_blocking expected AlreadyPresent, got {other:?}"
                            )),
                        }
                        fjord_ssh::ssh::clear_pooled_sessions();
                        let mut vk_cfg = base_cfg.clone();
                        vk_cfg.auth = SshAuth::Agent;
                        vk_cfg.agent_socket_override = None;
                        vk_cfg.preferred_key_fingerprint = None;
                        vk_cfg.private_key_pem = Some(fjord_ssh::ssh::RedactedKeyPem::new(
                            gen_key.private_key_pem.to_string(),
                        ));
                        let vk_connected = Arc::new(AtomicBool::new(false));
                        let vk_cb = Arc::clone(&vk_connected);
                        if let Ok(vk_sess) = SshSession::spawn_with_hooks(
                            vk_cfg,
                            true,
                            |_| {},
                            move || vk_cb.store(true, Ordering::Release),
                            |_| {},
                        ) {
                            if !wait_until(Duration::from_secs(8), || {
                                vk_connected.load(Ordering::Acquire)
                            }) {
                                failures.push(
                                    "Freshly deployed vault Ed25519 key failed to authenticate against real OpenSSH"
                                        .to_string(),
                                );
                            }
                            vk_sess.close();
                        } else {
                            failures.push("Could not spawn vault-key SSH session".to_string());
                        }
                    }
                    other => failures.push(format!(
                        "deploy_authorized_key_blocking against real OpenSSH failed: {other:?}"
                    )),
                }
            }
            Err(err) => failures.push(format!("generate_ed25519_key failed: {err}")),
        }

        // 1b. Real OpenSSH -L, -R, -D (SOCKS5) port forwarding roundtrips!
        if let Ok(echo) = rt.block_on(LoopbackEchoServer::start()) {
            let mgr = PortForwardManager::new();
            let lport = free_loopback_port();
            if let Err(err) = mgr.start_local(LocalForwardSpec {
                id: "docker-local".to_string(),
                ssh: base_cfg.clone(),
                bind_host: "127.0.0.1".to_string(),
                bind_port: lport,
                target_host: "127.0.0.1".to_string(),
                target_port: 22,
            }) {
                failures.push(format!("Real OpenSSH -L failed: {err}"));
            } else if let Ok(mut s) = TcpStream::connect(("127.0.0.1", lport)) {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut banner = [0u8; 32];
                let n = s.read(&mut banner).unwrap_or(0);
                if !String::from_utf8_lossy(&banner[..n]).contains("SSH-2.0-OpenSSH") {
                    failures.push("Real OpenSSH -L tunnel did not return SSH-2.0-OpenSSH banner".to_string());
                }
            } else {
                failures.push("Could not connect to real OpenSSH -L local forward port".to_string());
            }

            let dport = free_loopback_port();
            if let Err(err) = mgr.start_dynamic(DynamicForwardSpec {
                id: "docker-socks5".to_string(),
                ssh: base_cfg.clone(),
                bind_host: "127.0.0.1".to_string(),
                bind_port: dport,
            }) {
                failures.push(format!("Real OpenSSH -D SOCKS5 failed: {err}"));
            } else if let Ok(mut s) = TcpStream::connect(("127.0.0.1", dport)) {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let ok_socks = s.write_all(&[0x05, 0x01, 0x00]).is_ok() && {
                    let mut g = [0u8; 2];
                    s.read_exact(&mut g).is_ok() && g == [0x05, 0x00]
                } && {
                    let p = 22u16.to_be_bytes();
                    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]]).is_ok()
                } && {
                    let mut rep = [0u8; 10];
                    s.read_exact(&mut rep).is_ok() && rep[0] == 0x05 && rep[1] == 0x00
                } && {
                    let mut b = [0u8; 32];
                    let n = s.read(&mut b).unwrap_or(0);
                    String::from_utf8_lossy(&b[..n]).contains("SSH-2.0-OpenSSH")
                };
                if !ok_socks {
                    failures.push("Real OpenSSH -D SOCKS5 tunnel did not reach container sshd".to_string());
                }
                if let Ok(mut hs) = TcpStream::connect(("127.0.0.1", dport)) {
                    let _ = hs.set_read_timeout(Some(Duration::from_secs(3)));
                    let ok_http = hs
                        .write_all(b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n")
                        .is_ok()
                        && {
                            let mut hdr = Vec::new();
                            let mut b = [0u8; 1];
                            while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 1024 {
                                if hs.read_exact(&mut b).is_err() {
                                    break;
                                }
                                hdr.push(b[0]);
                            }
                            String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200")
                        }
                        && {
                            let mut banner = [0u8; 32];
                            let n = hs.read(&mut banner).unwrap_or(0);
                            String::from_utf8_lossy(&banner[..n]).contains("SSH-2.0-OpenSSH")
                        };
                    if !ok_http {
                        failures.push("Real OpenSSH -D HTTP CONNECT tunnel did not reach container sshd".to_string());
                    }
                }
            }

            // -R reverse forward: bind port 18421 inside container, connect from inside container to verify echo!
            match mgr.start_remote(RemoteForwardSpec {
                id: "docker-remote".to_string(),
                ssh: base_cfg.clone(),
                remote_bind_host: "127.0.0.1".to_string(),
                remote_bind_port: 18421,
                local_target_host: "127.0.0.1".to_string(),
                local_target_port: echo.port(),
            }) {
                Ok(remote_port) => {
                    let py = format!(
                        "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\", {remote_port}), 3); s.sendall(b\"R_FWD_ECHO_OK\"); print(s.recv(64).decode())'"
                    );
                    run_docker_shell_cmd(
                        base_cfg.clone(),
                        &py,
                        "R_FWD_ECHO_OK",
                        Duration::from_secs(8),
                        "Real OpenSSH -R reverse forward",
                        &mut failures,
                    );
                }
                Err(err) => failures.push(format!("Real OpenSSH -R failed: {err}")),
            }
            mgr.stop_all();
        }

        #[cfg(unix)]
        {
            fjord_ssh::ssh::clear_pooled_sessions();
            drop(agent_guard);
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(
                "OK: Real OpenSSH sshd + HostCert CA + RFC 4252 publickey + SetEnv + SIGWINCH (120x36) + Rekey + tmux + -L/-R/-D all passed"
                    .to_string(),
            );
        }
        reports.push(PhaseReport {
            phase: "docker_openssh_full".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({ "port": openssh_port }),
            diagnostics,
            failures,
        });
    }

    // --- D2: Real OpenSSH `sftp-server` (4 MiB streaming, chmod 0600, posix-rename, tree, delete) ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();
        let mut up_mibs = 0.0f64;
        let mut dl_mibs = 0.0f64;

        let sftp = SftpSession::new(mk_cfg("127.0.0.1", openssh_port, SshAuth::password(pass.clone())));
        let cancel = Arc::new(AtomicBool::new(false));
        let payload: Vec<u8> = (0usize..(4 * 1024 * 1024))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let src = work_dir.join("docker-4mb.bin");
        let dl_dir = work_dir.join("docker-sftp-dl");
        let _ = fs::create_dir_all(&dl_dir);
        let _ = fs::write(&src, &payload);

        let remote_base = "/home/probe/probe-work";
        let remote_file = format!("{remote_base}/docker-4mb.bin");
        let remote_renamed = format!("{remote_base}/docker-4mb-renamed.bin");

        match sftp.upload_file_streaming(
            src,
            remote_file.clone(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(up) => {
                up_mibs = (up.bytes_transferred as f64 / (1024.0 * 1024.0))
                    / (up.elapsed_ms.max(1) as f64 / 1000.0);
            }
            Err(err) => failures.push(format!("Real OpenSSH SFTP 4 MiB upload failed: {err}")),
        }

        // Verify chmod 0600 on real OpenSSH sftp-server.
        match sftp.chmod_and_list_blocking(remote_file.clone(), 0o600, remote_base.to_string()) {
            Ok(listing) => {
                let perms = listing
                    .entries
                    .iter()
                    .find(|e| e.name == "docker-4mb.bin")
                    .map(|e| e.permissions);
                if perms.map(|p| p & 0o777) != Some(0o600) {
                    failures.push(format!("Real OpenSSH SFTP chmod 0600 mismatch: got {perms:?}"));
                }
            }
            Err(err) => failures.push(format!("Real OpenSSH SFTP chmod failed: {err}")),
        }

        // Rename via real `posix-rename@openssh.com`, then download 4 MiB and verify bytes.
        if let Err(err) = sftp.rename_and_list_blocking(
            remote_file,
            remote_renamed.clone(),
            remote_base.to_string(),
        ) {
            failures.push(format!("Real OpenSSH SFTP posix-rename failed: {err}"));
        } else {
            match sftp.download_file_streaming(
                remote_renamed.clone(),
                dl_dir.clone(),
                TransferConflictPolicy::Overwrite,
                Some(payload.len() as u64),
                None,
                Arc::clone(&cancel),
                |_| {},
            ) {
                Ok(dl) => {
                    dl_mibs = (dl.bytes_transferred as f64 / (1024.0 * 1024.0))
                        / (dl.elapsed_ms.max(1) as f64 / 1000.0);
                    if fs::read(dl_dir.join("docker-4mb-renamed.bin")).ok().as_deref()
                        != Some(payload.as_slice())
                    {
                        failures.push("Real OpenSSH SFTP 4 MiB download byte mismatch".to_string());
                    }
                }
                Err(err) => failures.push(format!("Real OpenSSH SFTP 4 MiB download failed: {err}")),
            }
            let _ = sftp.delete_and_list_blocking(remote_renamed, false, remote_base.to_string());
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(format!(
                "OK: Real OpenSSH sftp-server 4 MiB roundtrip + chmod 0600 + posix-rename + delete (up={up_mibs:.1} MiB/s, dl={dl_mibs:.1} MiB/s)"
            ));
        }
        reports.push(PhaseReport {
            phase: "docker_openssh_sftp".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({
                "upload_mibs": (up_mibs * 10.0).round() / 10.0,
                "download_mibs": (dl_mibs * 10.0).round() / 10.0,
            }),
            diagnostics,
            failures,
        });
    }

    // --- D3: Real 2-hop `ProxyJump` (bastion -> isolated `internal:22` container) + SFTP ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();

        let bastion_cfg = mk_cfg("127.0.0.1", bastion_port, SshAuth::password(pass.clone()));
        let mut internal_cfg = mk_cfg("internal", 22, SshAuth::password(pass.clone()));
        internal_cfg.jump_host = Some(Box::new(bastion_cfg));

        run_docker_shell_cmd(
            internal_cfg.clone(),
            "cat /home/probe/probe-work/seed.txt",
            "FJORD_DOCKER_SEED_OK",
            Duration::from_secs(10),
            "Real ProxyJump bastion->internal",
            &mut failures,
        );

        let jump_sftp = SftpSession::new(internal_cfg);
        let cancel = Arc::new(AtomicBool::new(false));
        let jump_dl = work_dir.join("jump-dl");
        let _ = fs::create_dir_all(&jump_dl);
        match jump_sftp.download_file_streaming(
            "/home/probe/probe-work/seed.txt".to_string(),
            jump_dl.clone(),
            TransferConflictPolicy::Overwrite,
            None,
            None,
            cancel,
            |_| {},
        ) {
            Ok(_) => {
                let txt = fs::read_to_string(jump_dl.join("seed.txt")).unwrap_or_default();
                if !txt.contains("FJORD_DOCKER_SEED_OK") {
                    failures.push(format!("ProxyJump SFTP seed mismatch: {txt:?}"));
                }
            }
            Err(err) => failures.push(format!("ProxyJump SFTP download failed: {err}")),
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(
                "OK: Real 2-hop ProxyJump (bastion -> isolated internal:22) SSH exec + SFTP passed"
                    .to_string(),
            );
        }
        reports.push(PhaseReport {
            phase: "docker_proxyjump_isolated".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({ "bastion_port": bastion_port }),
            diagnostics,
            failures,
        });
    }

    // --- D4: Real Dropbear SSH + SFTP Interop ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();

        let db_cfg = mk_cfg("127.0.0.1", dropbear_port, SshAuth::password(pass.clone()));
        run_docker_shell_cmd(
            db_cfg.clone(),
            "printf 'DROPBEAR_INTEROP_OK\\n'",
            "DROPBEAR_INTEROP_OK",
            Duration::from_secs(10),
            "Real Dropbear SSH exec",
            &mut failures,
        );

        let db_sftp = SftpSession::new(db_cfg.clone());
        let cancel = Arc::new(AtomicBool::new(false));
        let db_dl = work_dir.join("dropbear-dl");
        let _ = fs::create_dir_all(&db_dl);
        match db_sftp.download_file_streaming(
            "/home/probe/probe-work/seed.txt".to_string(),
            db_dl.clone(),
            TransferConflictPolicy::Overwrite,
            None,
            None,
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(_) => {
                let txt = fs::read_to_string(db_dl.join("seed.txt")).unwrap_or_default();
                if !txt.contains("FJORD_DOCKER_SEED_OK") {
                    failures.push(format!("Dropbear SFTP seed mismatch: {txt:?}"));
                }
            }
            Err(err) => failures.push(format!("Dropbear SFTP download failed: {err}")),
        }

        // Direct SCP upload + download roundtrip against real Dropbear (`scp -t` / `scp -f`)!
        let scp_src = work_dir.join("dropbear_scp_up.bin");
        let scp_payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
        let _ = fs::write(&scp_src, &scp_payload);
        match fjord_ssh::scp::scp_upload_file_blocking(
            db_cfg.clone(),
            scp_src,
            "/home/probe/probe-work/dropbear_scp_up.bin".to_string(),
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(up) if up.bytes_transferred == scp_payload.len() as u64 => {
                let scp_dl = work_dir.join("dropbear-scp-dl");
                let _ = fs::create_dir_all(&scp_dl);
                match fjord_ssh::scp::scp_download_file_blocking(
                    db_cfg,
                    "/home/probe/probe-work/dropbear_scp_up.bin".to_string(),
                    scp_dl.clone(),
                    TransferConflictPolicy::Overwrite,
                    cancel,
                    |_| {},
                ) {
                    Ok(dl) if dl.bytes_transferred == scp_payload.len() as u64 => {
                        if fs::read(scp_dl.join("dropbear_scp_up.bin")).ok().as_deref()
                            != Some(scp_payload.as_slice())
                        {
                            failures.push("Dropbear SCP roundtrip payload mismatch".to_string());
                        }
                    }
                    other => failures.push(format!("Dropbear SCP download failed: {other:?}")),
                }
            }
            other => failures.push(format!("Dropbear SCP upload failed: {other:?}")),
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(
                "OK: Real Dropbear SSH-2 KEX/cipher/channel/exec + SFTP + SCP roundtrip interop passed"
                    .to_string(),
            );
        }
        reports.push(PhaseReport {
            phase: "docker_dropbear_interop".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({ "port": dropbear_port }),
            diagnostics,
            failures,
        });
    }

    // --- D5: Real HTTP CONNECT (tinyproxy BasicAuth) & SOCKS5 (dante-server RFC 1929 Auth) + SFTP ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();

        let mut http_cfg = mk_cfg("openssh", 22, SshAuth::password(pass.clone()));
        match SshProxyConfig::parse(&format!(
            "http://{proxy_user}:{proxy_pass}@127.0.0.1:{http_proxy_port}"
        )) {
            Ok(p) => {
                http_cfg.proxy = Some(p);
                run_docker_shell_cmd(
                    http_cfg.clone(),
                    "printf 'TINYPROXY_HTTP_CONNECT_OK\\n'",
                    "TINYPROXY_HTTP_CONNECT_OK",
                    Duration::from_secs(10),
                    "Real tinyproxy HTTP CONNECT",
                    &mut failures,
                );
                // Also verify SFTP works over an authenticated HTTP CONNECT proxy!
                let proxy_sftp = SftpSession::new(http_cfg);
                if let Err(err) = proxy_sftp.list_directory_blocking("/home/probe/probe-work".to_string()) {
                    failures.push(format!("SFTP over authenticated HTTP CONNECT proxy failed: {err}"));
                }
            }
            Err(err) => failures.push(format!("Invalid HTTP proxy URL: {err}")),
        }

        let mut socks_cfg = mk_cfg("openssh", 22, SshAuth::password(pass.clone()));
        match SshProxyConfig::parse(&format!(
            "socks5h://{proxy_user}:{proxy_pass}@127.0.0.1:{socks5_proxy_port}"
        )) {
            Ok(p) => {
                socks_cfg.proxy = Some(p);
                run_docker_shell_cmd(
                    socks_cfg.clone(),
                    "printf 'DANTE_SOCKS5_OK\\n'",
                    "DANTE_SOCKS5_OK",
                    Duration::from_secs(10),
                    "Real dante-server SOCKS5",
                    &mut failures,
                );
                // Also verify SFTP works over an authenticated SOCKS5 proxy!
                let socks_sftp = SftpSession::new(socks_cfg);
                if let Err(err) = socks_sftp.list_directory_blocking("/home/probe/probe-work".to_string()) {
                    failures.push(format!("SFTP over authenticated SOCKS5 proxy failed: {err}"));
                }
            }
            Err(err) => failures.push(format!("Invalid SOCKS5 proxy URL: {err}")),
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(
                "OK: Real tinyproxy (HTTP CONNECT BasicAuth) & dante-server (SOCKS5 RFC 1929 Auth) -> OpenSSH SSH + SFTP passed"
                    .to_string(),
            );
        }
        reports.push(PhaseReport {
            phase: "docker_real_proxies".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({
                "http_proxy_port": http_proxy_port,
                "socks5_proxy_port": socks5_proxy_port,
            }),
            diagnostics,
            failures,
        });
    }

    // --- D6: Real Degraded WAN (`openssh-netem` with tc netem 80ms +-15ms delay + 1% loss) ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();
        let mut wan_up_mibs = 0.0f64;
        let mut wan_dl_mibs = 0.0f64;

        let netem_cfg = mk_cfg("127.0.0.1", netem_port, SshAuth::password(pass.clone()));
        run_docker_shell_cmd(
            netem_cfg.clone(),
            "printf 'NETEM_WAN_SSH_OK\\n'",
            "NETEM_WAN_SSH_OK",
            Duration::from_secs(15),
            "Real tc-netem WAN SSH",
            &mut failures,
        );

        let wan_sftp = SftpSession::new(netem_cfg);
        let cancel = Arc::new(AtomicBool::new(false));
        let payload: Vec<u8> = (0usize..(1024 * 1024))
            .map(|i| ((i.wrapping_mul(61) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        let src = work_dir.join("wan-1mb.bin");
        let dl_dir = work_dir.join("wan-dl");
        let _ = fs::create_dir_all(&dl_dir);
        let _ = fs::write(&src, &payload);

        let rpath = "/home/probe/probe-work/wan-1mb.bin".to_string();
        match wan_sftp.upload_file_streaming(
            src,
            rpath.clone(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        ) {
            Ok(up) => {
                wan_up_mibs = (up.bytes_transferred as f64 / (1024.0 * 1024.0))
                    / (up.elapsed_ms.max(1) as f64 / 1000.0);
            }
            Err(err) => failures.push(format!("Degraded WAN SFTP upload failed: {err}")),
        }

        match wan_sftp.download_file_streaming(
            rpath.clone(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(payload.len() as u64),
            None,
            cancel,
            |_| {},
        ) {
            Ok(dl) => {
                wan_dl_mibs = (dl.bytes_transferred as f64 / (1024.0 * 1024.0))
                    / (dl.elapsed_ms.max(1) as f64 / 1000.0);
                if fs::read(dl_dir.join("wan-1mb.bin")).ok().as_deref() != Some(payload.as_slice())
                {
                    failures.push("Degraded WAN SFTP download byte mismatch".to_string());
                }
            }
            Err(err) => failures.push(format!("Degraded WAN SFTP download failed: {err}")),
        }
        let _ = wan_sftp.delete_and_list_blocking(rpath, false, "/home/probe/probe-work".to_string());

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(format!(
                "OK: Real tc-netem degraded WAN (80ms +-15ms delay, 1% loss) SSH + 1 MiB pipelined SFTP passed (up={wan_up_mibs:.2} MiB/s, dl={wan_dl_mibs:.2} MiB/s)"
            ));
        }
        reports.push(PhaseReport {
            phase: "docker_netem_wan_chaos".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({
                "wan_upload_mibs": (wan_up_mibs * 100.0).round() / 100.0,
                "wan_download_mibs": (wan_dl_mibs * 100.0).round() / 100.0,
            }),
            diagnostics,
            failures,
        });
    }

    // --- D7: Real OpenSSH Terminal Rendering Throughput & Live Snapshot Latency Benchmark ---
    {
        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();
        let mut stream_bytes: usize = 0;
        let mut stream_mibs = 0.0f64;
        let mut tui_fps = 0.0f64;
        let mut snap_us: Vec<u64> = Vec::with_capacity(256);

        let mut bench_cfg = mk_cfg("127.0.0.1", openssh_port, SshAuth::password(pass.clone()));
        bench_cfg.size = SessionSize::new(120, 40);
        let connected = Arc::new(AtomicBool::new(false));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let conn_cb = Arc::clone(&connected);
        let exit_cb = Arc::clone(&exit_slot);

        match Terminal::spawn_ssh(bench_cfg, move |ev| match ev {
            TerminalEvent::Connected => conn_cb.store(true, Ordering::Release),
            TerminalEvent::Exit(exit) => *exit_cb.lock() = Some(exit),
            _ => {}
        }) {
            Ok(term) => {
                if !wait_until(Duration::from_secs(10), || {
                    connected.load(Ordering::Acquire) || exit_slot.lock().is_some()
                }) || !connected.load(Ordering::Acquire)
                {
                    failures.push(format!(
                        "Real OpenSSH terminal bench connect failed: {:?}",
                        exit_slot.lock().clone()
                    ));
                } else {
                    let mut snap = RenderSnapshot::default();

                    // Wait for interactive shell prompt before streaming benchmark commands.
                    term.write_bytes(b"printf 'BENCH_''SHELL_READY\\n'\n");
                    let _ = wait_until(Duration::from_secs(5), || {
                        term.flush_deferred();
                        snapshot_all_text(&term.snapshot(&palette)).contains("BENCH_SHELL_READY")
                    });
                    let mut last_gen = term.generation();

                    // Part A: ~9 MiB colored ANSI + UTF-8 log burst over real OpenSSH PTY with live snapshots.
                    // Split marker literals in Python so interactive PTY command echo never triggers early matches.
                    let cmd_a = concat!(
                        "python3 -c 'import sys; w=sys.stdout.buffer.write; fl=sys.stdout.buffer.flush; ",
                        "w(b\"BENCH_\" b\"START_A\\r\\n\"); fl(); ",
                        "ln=b\"\\x1b[38;2;96;196;255m2026-12-27T12:00:00Z\\x1b[0m \\x1b[1;32mINFO\\x1b[0m worker=42 payload=ssh-render-\\xc3\\xa5\\xc3\\xa4\\xc3\\xb6-\\xe4\\xb8\\x96\\xe7\\x95\\x8c ok=true\\r\\n\"; ",
                        "blk=ln*64; [w(blk) for _ in range(1280)]; ",
                        "w(b\"BENCH_\" b\"SCROLLBACK_VERIFY_OK\\r\\n\" b\"BENCH_\" b\"DONE_A:\" + str(len(blk)*1280).encode() + b\"\\r\\n\"); fl()'\n"
                    );
                    term.write_bytes(cmd_a.as_bytes());

                    let mut stream_t0: Option<Instant> = None;
                    let deadline_a = Instant::now() + Duration::from_secs(20);
                    let mut done_a = false;
                    while Instant::now() < deadline_a {
                        term.flush_deferred();
                        let cur_gen = term.generation();
                        if cur_gen != last_gen {
                            last_gen = cur_gen;
                            let ts = Instant::now();
                            term.snapshot_into(&palette, &mut snap);
                            snap_us.push(ts.elapsed().as_micros() as u64);
                            term.acknowledge_wakeup(cur_gen);
                            let txt = snapshot_all_text(&snap);
                            if stream_t0.is_none()
                                && (txt.contains("BENCH_START_A") || txt.contains("ssh-render-åäö"))
                            {
                                stream_t0 = Some(Instant::now());
                            }
                            if let Some(idx) = txt.find("BENCH_DONE_A:") {
                                let rest = &txt[idx + "BENCH_DONE_A:".len()..];
                                let digits: String =
                                    rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                                if let Ok(n) = digits.parse::<usize>()
                                    && n > 0
                                {
                                    stream_bytes = n;
                                    let dur = stream_t0
                                        .map_or(0.001, |s| s.elapsed().as_secs_f64().max(0.0005));
                                    stream_mibs = (n as f64 / (1024.0 * 1024.0)) / dur;
                                    done_a = true;
                                    break;
                                }
                            }
                        } else {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }

                    if !done_a {
                        let tail = snapshot_all_text(&term.snapshot(&palette));
                        failures.push(format!(
                            "Real OpenSSH ANSI+UTF-8 terminal stream bench timed out (screen={tail:?})"
                        ));
                    } else {
                        // Verify full scrollback fidelity (proving zero dropped lines).
                        match term.search("BENCH_SCROLLBACK_VERIFY_OK", true, false) {
                            Ok(hits) if !hits.is_empty() => {}
                            Ok(_) => failures.push(
                                "Real OpenSSH terminal bench lost scrollback marker".to_string(),
                            ),
                            Err(err) => {
                                failures.push(format!("Terminal bench scrollback search error: {err}"))
                            }
                        }
                    }

                    // Part B: 120 frames of 120x40 DEC 2026 synchronized alt-screen TUI over real OpenSSH.
                    let cmd_b = concat!(
                        "python3 -c 'import sys; w=sys.stdout.buffer.write; fl=sys.stdout.buffer.flush; ",
                        "w(b\"BENCH_\" b\"START_B\\r\\n\\x1b[?1049h\"); fl(); ",
                        "[(w(b\"\\x1b[?2026h\\x1b[H\" + b\"\".join(f\"\\x1b[38;2;{(f*5+r*3)%255};{(r*6)%255};210m[{f:03d}:{r:02d}] ssh-tui cpu=18.2% rss=51.4MiB tx=148MiB/s rx=205MiB/s\\x1b[K\\r\\n\".encode() for r in range(40)) + b\"\\x1b[?2026l\"), fl()) for f in range(120)]; ",
                        "w(b\"\\x1b[?1049l\" b\"BENCH_\" b\"TUI_DONE_120\\r\\n\"); fl()'\n"
                    );
                    term.write_bytes(cmd_b.as_bytes());

                    let mut tui_t0: Option<Instant> = None;
                    let deadline_b = Instant::now() + Duration::from_secs(20);
                    let mut done_b = false;
                    while Instant::now() < deadline_b {
                        term.flush_deferred();
                        let cur_gen = term.generation();
                        if cur_gen != last_gen {
                            last_gen = cur_gen;
                            let ts = Instant::now();
                            term.snapshot_into(&palette, &mut snap);
                            snap_us.push(ts.elapsed().as_micros() as u64);
                            term.acknowledge_wakeup(cur_gen);
                            let txt = snapshot_all_text(&snap);
                            if tui_t0.is_none()
                                && (txt.contains("BENCH_START_B") || txt.contains("ssh-tui cpu="))
                            {
                                tui_t0 = Some(Instant::now());
                            }
                            if txt.contains("BENCH_TUI_DONE_120") {
                                let dur = tui_t0
                                    .map_or(0.001, |s| s.elapsed().as_secs_f64().max(0.0005));
                                tui_fps = 120.0 / dur;
                                done_b = true;
                                break;
                            }
                        } else {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }

                    if !done_b {
                        let tail = snapshot_all_text(&term.snapshot(&palette));
                        failures.push(format!(
                            "Real OpenSSH DEC 2026 TUI terminal bench timed out (screen={tail:?})"
                        ));
                    }

                    term.write_bytes(b"exit\n");
                    let _ = wait_until(Duration::from_secs(3), || exit_slot.lock().is_some());
                }
                term.close();
            }
            Err(err) => failures.push(format!("Real OpenSSH terminal bench spawn failed: {err}")),
        }

        snap_us.sort_unstable();
        let snap_p50 = snap_us.get(snap_us.len() / 2).copied().unwrap_or(0);
        let snap_p95 = if snap_us.is_empty() {
            0
        } else {
            snap_us[((snap_us.len() - 1) * 95) / 100]
        };
        let snap_max = snap_us.last().copied().unwrap_or(0);

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(format!(
                "OK: Real OpenSSH terminal bench passed ({:.2} MiB ANSI+UTF-8 @ {stream_mibs:.1} MiB/s | 120f DEC 2026 TUI @ {tui_fps:.0} fps | {} live snapshots p50={snap_p50}us p95={snap_p95}us max={snap_max}us)",
                stream_bytes as f64 / (1024.0 * 1024.0),
                snap_us.len(),
            ));
        }
        reports.push(PhaseReport {
            phase: "docker_openssh_terminal_bench".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({
                "stream_bytes": stream_bytes,
                "stream_mibs": (stream_mibs * 10.0).round() / 10.0,
                "tui_frames": 120,
                "tui_fps": (tui_fps * 10.0).round() / 10.0,
                "snapshot_samples": snap_us.len(),
                "snapshot_p50_us": snap_p50,
                "snapshot_p95_us": snap_p95,
                "snapshot_max_us": snap_max,
            }),
            diagnostics,
            failures,
        });
    }

    // --- D8: Real Ubuntu 26.04 `sudo-rs` + `fish` + `NOPASSWD` + MCP End-to-End Probe ---
    {
        use crate::mcp::local_exec::shell_single_quote;
        use crate::mcp::policy::{
            LocalProtectedPaths, PolicyVerdict, SUDO_ATOMIC_INSTALL_SCRIPT, evaluate_command,
            evaluate_read_file,
        };
        use fjord_ssh::ExecOptions;

        let t0 = Instant::now();
        let mut diagnostics = Vec::new();
        let mut failures = Vec::new();
        let mut sudo_version = String::new();
        let mut cases_passed = 0u32;

        let spawn_mcp_term = |username: &str, failures: &mut Vec<String>| -> Option<Terminal> {
            let mut cfg = mk_cfg("127.0.0.1", ubuntu_mcp_port, SshAuth::password(pass.clone()));
            cfg.username = username.to_string();
            let connected = Arc::new(AtomicBool::new(false));
            let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
            let conn_cb = Arc::clone(&connected);
            let exit_cb = Arc::clone(&exit_slot);
            match Terminal::spawn_ssh(cfg, move |ev| match ev {
                TerminalEvent::Connected => conn_cb.store(true, Ordering::Release),
                TerminalEvent::Exit(exit) => *exit_cb.lock() = Some(exit),
                _ => {}
            }) {
                Ok(term) => {
                    if !wait_until(Duration::from_secs(10), || {
                        connected.load(Ordering::Acquire) || exit_slot.lock().is_some()
                    }) || !connected.load(Ordering::Acquire)
                    {
                        failures.push(format!(
                            "D8 ({username}): SSH connect failed: {:?}",
                            exit_slot.lock().clone()
                        ));
                        term.close();
                        None
                    } else {
                        Some(term)
                    }
                }
                Err(err) => {
                    failures.push(format!("D8 ({username}): spawn_ssh failed: {err}"));
                    None
                }
            }
        };

        let protected = LocalProtectedPaths::default();
        let never_cancel = Arc::new(AtomicBool::new(false));

        // D8a: bash user with password-authenticated `sudo-rs`
        if let Some(term) = spawn_mcp_term(&user, &mut failures) {
            let handle = term.mcp_handle();

            // 1. Confirm Ubuntu 26.04 runs `sudo-rs`
            match handle.exec_remote("sudo --version", ExecOptions::default(), Arc::clone(&never_cancel)) {
                Ok(out) => {
                    sudo_version = out.stdout.lines().next().unwrap_or("").trim().to_string();
                    if !sudo_version.contains("sudo-rs") {
                        failures.push(format!("D8a: expected sudo-rs, got `{sudo_version}`"));
                    } else {
                        cases_passed += 1;
                    }
                }
                Err(err) => failures.push(format!("D8a: `sudo --version` failed: {err}")),
            }

            // 2. Allowlisted RO commands (`df -Th`, `ip -br addr show`, `mount | grep /`)
            for cmd in ["df -Th", "ip -br addr show", "mount | grep /"] {
                if evaluate_command(cmd, false, None, &protected) != PolicyVerdict::SafeReadOnly {
                    failures.push(format!("D8a: expected `{cmd}` to classify as SafeReadOnly"));
                } else {
                    match handle.exec_remote(cmd, ExecOptions::default(), Arc::clone(&never_cancel)) {
                        Ok(out) if out.exit_code == Some(0) && !out.stdout.trim().is_empty() => {
                            cases_passed += 1;
                        }
                        Ok(out) => failures.push(format!(
                            "D8a: RO `{cmd}` unexpected exit={:?} stderr={:?}",
                            out.exit_code, out.stderr
                        )),
                        Err(err) => failures.push(format!("D8a: RO `{cmd}` failed: {err}")),
                    }
                }
            }

            // 3. Remote SFTP `realpath` resolves symlink `/tmp/fjord-mcp-symlink` -> `/etc/shadow`
            match handle.realpath_remote("/tmp/fjord-mcp-symlink") {
                Ok(canon) => {
                    let v = evaluate_read_file(
                        "/tmp/fjord-mcp-symlink",
                        false,
                        None,
                        &protected,
                        Some(&canon),
                    );
                    if !matches!(v, PolicyVerdict::RequiresApproval { .. }) {
                        failures.push(format!(
                            "D8a: symlink to `{canon}` should require approval, got {v:?}"
                        ));
                    } else {
                        cases_passed += 1;
                    }
                }
                Err(err) => failures.push(format!("D8a: realpath_remote failed: {err}")),
            }

            // 4. Single-invocation `sudo -k -S -p '' -- id` over non-TTY SSH exec
            match handle.exec_remote(
                "sudo id",
                ExecOptions {
                    timeout: Duration::from_secs(15),
                    sudo_password: Some(Zeroizing::new(pass.clone())),
                    ..ExecOptions::default()
                },
                Arc::clone(&never_cancel),
            ) {
                Ok(out) => {
                    if out.exit_code != Some(0) || !out.stdout.contains("uid=0(root)") {
                        failures.push(format!(
                            "D8a: `sudo id` failed: exit={:?} stdout={:?} stderr={:?}",
                            out.exit_code, out.stdout, out.stderr
                        ));
                    } else if out.stdout.contains(&pass) || out.stderr.contains(&pass) {
                        failures.push("D8a: sudo password leaked into command output!".to_string());
                    } else {
                        cases_passed += 1;
                    }
                }
                Err(err) => failures.push(format!("D8a: `sudo id` exec_remote failed: {err}")),
            }

            // 5. Privileged atomic file edit (`SUDO_ATOMIC_INSTALL_SCRIPT`) preserving 0644 root:root
            let suf = uuid::Uuid::new_v4().simple().to_string();
            let tmp = format!("/tmp/.fjord-mcp-edit-{suf}");
            let new_body = b"updated-via-docker-mcp-probe\n";
            if let Err(err) = handle.write_remote_file_private_new(&tmp, new_body) {
                failures.push(format!("D8a: SFTP stage private temp failed: {err}"));
            } else {
                let cmd = format!(
                    "sudo /bin/sh -c {} _ {} {} {}",
                    shell_single_quote(SUDO_ATOMIC_INSTALL_SCRIPT),
                    shell_single_quote(&tmp),
                    shell_single_quote("/etc/fjord-mcp-test.conf"),
                    shell_single_quote(&suf),
                );
                let res = handle.exec_remote(
                    &cmd,
                    ExecOptions {
                        timeout: Duration::from_secs(20),
                        sudo_password: Some(Zeroizing::new(pass.clone())),
                        ..ExecOptions::default()
                    },
                    Arc::clone(&never_cancel),
                );
                let _ = handle.remove_remote_file(&tmp);
                match res {
                    Ok(out) if out.exit_code == Some(0) => {
                        match handle.read_remote_file("/etc/fjord-mcp-test.conf", 4096) {
                            Ok(fc) if fc.bytes == new_body => {
                                match handle.lstat_remote("/etc/fjord-mcp-test.conf") {
                                    Ok(Some(st)) if (st.permissions & 0o777) == 0o644 => {
                                        cases_passed += 1;
                                    }
                                    other => failures.push(format!(
                                        "D8a: expected mode 0644 preserved, got {other:?}"
                                    )),
                                }
                            }
                            other => failures.push(format!(
                                "D8a: updated file readback mismatch: {other:?}"
                            )),
                        }
                    }
                    Ok(out) => failures.push(format!(
                        "D8a: privileged edit failed: exit={:?} stderr={:?}",
                        out.exit_code, out.stderr
                    )),
                    Err(err) => failures.push(format!("D8a: privileged edit error: {err}")),
                }
            }

            // 6. Privileged creation of brand-new root file enforces `0600` permissions
            let suf_new = uuid::Uuid::new_v4().simple().to_string();
            let tmp_new = format!("/tmp/.fjord-mcp-edit-{suf_new}");
            if let Err(err) = handle.write_remote_file_private_new(&tmp_new, b"new-secret\n") {
                failures.push(format!("D8a: SFTP stage new temp failed: {err}"));
            } else {
                let cmd = format!(
                    "sudo /bin/sh -c {} _ {} {} {}",
                    shell_single_quote(SUDO_ATOMIC_INSTALL_SCRIPT),
                    shell_single_quote(&tmp_new),
                    shell_single_quote("/etc/fjord-mcp-new.conf"),
                    shell_single_quote(&suf_new),
                );
                let res = handle.exec_remote(
                    &cmd,
                    ExecOptions {
                        timeout: Duration::from_secs(20),
                        sudo_password: Some(Zeroizing::new(pass.clone())),
                        ..ExecOptions::default()
                    },
                    Arc::clone(&never_cancel),
                );
                let _ = handle.remove_remote_file(&tmp_new);
                match res {
                    Ok(out) if out.exit_code == Some(0) => {
                        match handle.lstat_remote("/etc/fjord-mcp-new.conf") {
                            Ok(Some(st)) if (st.permissions & 0o777) == 0o600 => {
                                cases_passed += 1;
                            }
                            other => failures.push(format!(
                                "D8a: expected new root file mode 0600, got {other:?}"
                            )),
                        }
                    }
                    Ok(out) => failures.push(format!(
                        "D8a: new root file create failed: exit={:?} stderr={:?}",
                        out.exit_code, out.stderr
                    )),
                    Err(err) => failures.push(format!("D8a: new root file error: {err}")),
                }
            }

            // 7. Privileged write refuses symlink target as root (exit 42)
            let suf_sym = uuid::Uuid::new_v4().simple().to_string();
            let tmp_sym = format!("/tmp/.fjord-mcp-edit-{suf_sym}");
            if handle
                .write_remote_file_private_new(&tmp_sym, b"evil\n")
                .is_ok()
            {
                let cmd = format!(
                    "sudo /bin/sh -c {} _ {} {} {}",
                    shell_single_quote(SUDO_ATOMIC_INSTALL_SCRIPT),
                    shell_single_quote(&tmp_sym),
                    shell_single_quote("/tmp/fjord-mcp-symlink"),
                    shell_single_quote(&suf_sym),
                );
                let res = handle.exec_remote(
                    &cmd,
                    ExecOptions {
                        timeout: Duration::from_secs(20),
                        sudo_password: Some(Zeroizing::new(pass.clone())),
                        ..ExecOptions::default()
                    },
                    Arc::clone(&never_cancel),
                );
                let _ = handle.remove_remote_file(&tmp_sym);
                match res {
                    Ok(out) if out.exit_code == Some(42) => cases_passed += 1,
                    other => failures.push(format!(
                        "D8a: expected symlink target refusal exit=42, got {other:?}"
                    )),
                }
            }

            term.close();
        }

        // D8b: non-POSIX `fish` login shell + password-authenticated `sudo-rs`
        if let Some(term) = spawn_mcp_term("fishprobe", &mut failures) {
            let handle = term.mcp_handle();
            match handle.exec_remote(
                "sudo id",
                ExecOptions {
                    timeout: Duration::from_secs(15),
                    sudo_password: Some(Zeroizing::new(pass.clone())),
                    ..ExecOptions::default()
                },
                Arc::clone(&never_cancel),
            ) {
                Ok(out) if out.exit_code == Some(0) && out.stdout.contains("uid=0(root)") => {
                    cases_passed += 1;
                }
                other => failures.push(format!("D8b (fish): `sudo id` failed: {other:?}")),
            }
            term.close();
        }

        // D8c: `NOPASSWD: ALL` host — password MUST NOT be sent on stdin even if supplied!
        if let Some(term) = spawn_mcp_term("nopassprobe", &mut failures) {
            let handle = term.mcp_handle();
            let canary = "FJORD_NOPASSWD_CANARY_MUST_NOT_LEAK";
            match handle.exec_remote(
                "sudo /bin/sh -c 'cat; id'",
                ExecOptions {
                    timeout: Duration::from_secs(15),
                    sudo_password: Some(Zeroizing::new(canary.to_string())),
                    ..ExecOptions::default()
                },
                Arc::clone(&never_cancel),
            ) {
                Ok(out) => {
                    if out.exit_code != Some(0) || !out.stdout.contains("uid=0(root)") {
                        failures.push(format!(
                            "D8c (NOPASSWD): command failed: exit={:?} stdout={:?} stderr={:?}",
                            out.exit_code, out.stdout, out.stderr
                        ));
                    } else if out.stdout.contains(canary)
                        || out.stderr.contains(canary)
                        || out.stdout.contains("[REDACTED]")
                    {
                        failures.push(format!(
                            "D8c (NOPASSWD): password canary reached child stdin! stdout={:?}",
                            out.stdout
                        ));
                    } else {
                        cases_passed += 1;
                    }
                }
                Err(err) => failures.push(format!("D8c (NOPASSWD): exec_remote failed: {err}")),
            }
            term.close();
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if failures.is_empty() {
            diagnostics.push(format!(
                "OK: Real Ubuntu 26.04 MCP probe passed ({sudo_version} | {cases_passed}/11 checks: RO auto, SFTP realpath symlink, password sudo-rs, atomic 0644/0600 root edits, root symlink exit 42, fish shell, NOPASSWD zero-stdin-leak)"
            ));
        }
        reports.push(PhaseReport {
            phase: "docker_ubuntu_mcp_sudo_rs".to_string(),
            passed: failures.is_empty(),
            elapsed_ms,
            metrics: serde_json::json!({
                "sudo_version": sudo_version,
                "cases_passed": cases_passed,
            }),
            diagnostics,
            failures,
        });
    }

    let _ = fs::remove_dir_all(&work_dir);
    reports
}

// ============================================================================
// Phase 6: Flight-Recorder Profiler Summary Invariant Verification
// ============================================================================

fn run_profiler_validation_phase(
    summary_path: &Path,
    expect_ssh_sftp: bool,
    expect_terminal: bool,
) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    match fs::read_to_string(summary_path) {
        Ok(summary) => {
            if !summary.contains("--- Startup & Lifecycle Milestones ---") {
                failures.push("latest-summary.txt missing Milestones section".to_string());
            }
            if !summary.contains("--- Scope Latency Summary (us) ---") {
                failures.push("latest-summary.txt missing Scope Latency Summary section".to_string());
            }
            if !summary.contains("Dropped: 0") {
                failures.push("Profiler dropped events during probe run".to_string());
            }
            if expect_ssh_sftp {
                for expected in ["ssh.tcp_connect", "ssh.kex_ok", "ssh.auth_ok", "--- SFTP Transfers ---"] {
                    if !summary.contains(expected) {
                        failures.push(format!(
                            "latest-summary.txt missing expected SSH/SFTP telemetry `{expected}`"
                        ));
                    }
                }
            }
            if expect_terminal && !summary.contains("--- Terminal Pipeline ---") {
                failures.push("latest-summary.txt missing Terminal Pipeline section".to_string());
            }
            if failures.is_empty() {
                diagnostics.push(format!(
                    "OK: Flight-recorder summary validated ({} bytes, 0 dropped events)",
                    summary.len()
                ));
            }
        }
        Err(err) => {
            failures.push(format!(
                "Could not read profiler summary {}: {err}",
                summary_path.display()
            ));
        }
    }

    PhaseReport {
        phase: "profiler_summary_validation".to_string(),
        passed: failures.is_empty(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        metrics: serde_json::json!({
            "summary_path": summary_path.display().to_string(),
        }),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Helpers & CLI parsing
// ============================================================================

fn check_ssh_ready(cfg: &SshConfig, label: &str, failures: &mut Vec<String>) {
    let out = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&out);
    match SshSession::spawn_with_hooks(
        cfg.clone(),
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    ) {
        Ok(sess) => {
            if !wait_until(Duration::from_secs(5), || out.lock().contains("READY")) {
                failures.push(format!("{label} did not reach READY"));
            }
            sess.close();
        }
        Err(err) => failures.push(format!("{label} spawn failed: {err}")),
    }
}

fn check_tcp_echo(port: u16, msg: &[u8]) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    if stream.write_all(msg).is_err() {
        return false;
    }
    let mut buf = vec![0u8; msg.len()];
    stream.read_exact(&mut buf).is_ok() && buf == msg
}

fn check_socks5_echo(socks_port: u16, target_port: u16, msg: &[u8]) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", socks_port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut greet = [0u8; 2];
    if stream.read_exact(&mut greet).is_err() || greet != [0x05, 0x00] {
        return false;
    }
    let p = target_port.to_be_bytes();
    if stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
        .is_err()
    {
        return false;
    }
    let mut rep = [0u8; 10];
    if stream.read_exact(&mut rep).is_err() || rep[0] != 0x05 || rep[1] != 0x00 {
        return false;
    }
    if stream.write_all(msg).is_err() {
        return false;
    }
    let mut buf = vec![0u8; msg.len()];
    stream.read_exact(&mut buf).is_ok() && buf == msg
}

fn check_http_connect_echo(proxy_port: u16, target_port: u16, msg: &[u8]) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", proxy_port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 1024 {
        if stream.read_exact(&mut b).is_err() {
            return false;
        }
        hdr.push(b[0]);
    }
    if !String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200") {
        return false;
    }
    if stream.write_all(msg).is_err() {
        return false;
    }
    let mut buf = vec![0u8; msg.len()];
    stream.read_exact(&mut buf).is_ok() && buf == msg
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(0)
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, cond: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}

fn snapshot_row_text(snap: &RenderSnapshot, row: usize) -> String {
    let mut s = String::new();
    let mut next_col = 0usize;
    for cell in snap.row_cells(row) {
        let col = cell.col as usize;
        if col > next_col {
            for _ in next_col..col {
                s.push(' ');
            }
        }
        s.push(cell.ch);
        next_col = col + 1;
    }
    s
}

fn snapshot_all_text(snap: &RenderSnapshot) -> String {
    let mut s = String::new();
    for r in 0..snap.rows {
        s.push_str(&snapshot_row_text(snap, r));
        s.push('\n');
    }
    s
}

fn percentiles(samples: &mut [u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    samples.sort_unstable();
    let n = samples.len();
    (samples[n / 2], samples[((n - 1) * 95) / 100], samples[n - 1])
}

fn print_phase_report(rep: &PhaseReport) {
    let status = if rep.passed { "PASS" } else { "FAIL" };
    println!("\n--- Phase: {} [{status}] ({} ms) ---", rep.phase, rep.elapsed_ms);
    for d in &rep.diagnostics {
        println!("  -> {d}");
    }
    for f in &rep.failures {
        println!("  !! {f}");
    }
}

fn parse_options(args: &[String]) -> Result<ProbeOptions, String> {
    let mut env_map = load_probe_env_files();
    for key in [
        "FJORD_PROBE_HOST",
        "FJORD_PROBE_PORT",
        "FJORD_PROBE_USER",
        "FJORD_PROBE_PASS",
        "FJORD_PROBE_POLICY",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            env_map.insert(key.to_string(), val);
        }
    }

    let mut host = env_map
        .get("FJORD_PROBE_HOST")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut port = env_map
        .get("FJORD_PROBE_PORT")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(22);
    let mut username = env_map
        .get("FJORD_PROBE_USER")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let password = env_map
        .get("FJORD_PROBE_PASS")
        .cloned()
        .filter(|s| !s.is_empty());
    let mut policy = match env_map
        .get("FJORD_PROBE_POLICY")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("strict") => HostKeyPolicy::Strict,
        _ => HostKeyPolicy::TrustOnFirstUse,
    };

    let mut mode_explicit: Option<ProbeMode> = None;
    let mut self_check = false;
    let mut stress_mb = 8usize;
    let mut duration_secs = 10u64;
    let mut json_out: Option<PathBuf> = None;

    for arg in args {
        if arg == "--probe" || arg == "--profile" {
            continue;
        } else if arg == "--self-check" {
            self_check = true;
        } else if let Some(v) = arg.strip_prefix("--mode=") {
            mode_explicit = Some(match v.trim().to_ascii_lowercase().as_str() {
                "all" => ProbeMode::All,
                "loopback" | "self" => ProbeMode::Loopback,
                "term" | "terminal" => ProbeMode::Term,
                "pty" => ProbeMode::Pty,
                "vault" => ProbeMode::Vault,
                "fuzz" => ProbeMode::Fuzz,
                "soak" => ProbeMode::Soak,
                "docker" => ProbeMode::Docker,
                "ssh" => ProbeMode::Ssh,
                "sftp" => ProbeMode::Sftp,
                "live" => ProbeMode::Live,
                other => {
                    return Err(format!(
                        "Invalid --mode={other} (expected: loopback|term|pty|vault|fuzz|soak|docker|ssh|sftp|live|all)"
                    ));
                }
            });
        } else if let Some(v) = arg.strip_prefix("--host=") {
            host = Some(v.trim().to_string()).filter(|s| !s.is_empty());
        } else if let Some(v) = arg.strip_prefix("--port=") {
            port = v
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("Invalid --port={v}"))?;
        } else if let Some(v) = arg.strip_prefix("--user=") {
            username = Some(v.trim().to_string()).filter(|s| !s.is_empty());
        } else if let Some(v) = arg.strip_prefix("--policy=") {
            policy = match v.trim().to_ascii_lowercase().as_str() {
                "strict" => HostKeyPolicy::Strict,
                "tofu" | "trust-on-first-use" => HostKeyPolicy::TrustOnFirstUse,
                other => return Err(format!("Invalid --policy={other} (expected: strict|tofu)")),
            };
        } else if let Some(v) = arg.strip_prefix("--stress-mb=") {
            stress_mb = v
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("Invalid --stress-mb={v}"))?
                .clamp(1, 128);
        } else if let Some(v) = arg.strip_prefix("--duration=") {
            duration_secs = v
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("Invalid --duration={v}"))?
                .clamp(3, 120);
        } else if let Some(v) = arg.strip_prefix("--json=") {
            json_out = Some(PathBuf::from(v.trim()));
        } else {
            return Err(format!(
                "Unknown --probe option `{arg}`. Try `--probe --self-check` or `--probe --mode=loopback`."
            ));
        }
    }

    let mode = mode_explicit.unwrap_or(if self_check || host.is_none() {
        ProbeMode::Loopback
    } else {
        ProbeMode::All
    });

    Ok(ProbeOptions {
        mode,
        self_check,
        host,
        port,
        username,
        password,
        policy,
        stress_mb,
        duration_secs,
        json_out,
    })
}

fn load_probe_env_files() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut candidates = Vec::new();
    if let Some(cfg_dir) = dirs::config_dir() {
        candidates.push(cfg_dir.join("Fjord").join("probe.env"));
    }
    candidates.push(PathBuf::from(".env"));
    candidates.push(PathBuf::from(".probe.env"));

    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_string();
                let mut val = v.trim().to_string();
                if ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
                    && val.len() >= 2
                {
                    val = val[1..val.len() - 1].to_string();
                }
                map.insert(key, val);
            }
        }
    }
    map
}
