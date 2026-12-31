//! Pane header title parsing, path shortening, dropped-path shell quoting, and unit tests.

use super::*;

pub(super) fn is_windows_exe_path(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    (lower.contains('\\') || lower.contains('/'))
        && (lower.ends_with(".exe") || lower.ends_with(".com") || lower.ends_with(".bat"))
}

pub(super) fn shorten_home_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let home = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok());
    if let Some(home) = home
        && !home.is_empty()
    {
        let home_norm = home.trim_end_matches(['/', '\\']);
        if trimmed == home_norm {
            return "~".to_string();
        }
        if let Some(rest) = trimmed.strip_prefix(home_norm)
            && (rest.starts_with('/') || rest.starts_with('\\'))
        {
            return format!("~{rest}");
        }
    }
    trimmed.to_string()
}

pub(super) fn infer_app_from_title(raw_title: &str) -> Option<String> {
    let trimmed = raw_title.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Normalize Windows executable paths like `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe`.
    if trimmed.contains('\\')
        && trimmed
            .to_ascii_lowercase()
            .ends_with(".exe")
    {
        let exe = trimmed.rsplit('\\').next().unwrap_or(trimmed);
        let stem = exe
            .strip_suffix(".exe")
            .or_else(|| exe.strip_suffix(".EXE"))
            .unwrap_or(exe)
            .trim();
        if !stem.is_empty() {
            return Some(stem.to_ascii_lowercase());
        }
    }
    // Common `cmd: cwd` or `user@host: cwd` or `app — detail` patterns.
    let head = trimmed
        .split(['—', '–', '|'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let first = head.split_whitespace().next()?;
    let base = first
        .trim_start_matches('-')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first);
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    // Avoid treating bare directory paths (`~/Repositories/fjord`, `/usr/local`) as app names.
    if first.starts_with('/') || first.starts_with('~') || first.contains(":\\") {
        return None;
    }
    if base.is_empty() || base.contains('@') || base.contains(':') {
        return None;
    }
    let lower = base.to_ascii_lowercase();
    let multi = matches!(
        lower.as_str(),
        "cargo" | "docker" | "podman" | "git" | "npm" | "pnpm" | "yarn" | "bun" | "kubectl" | "go" | "uv"
    );
    if multi
        && let Some(second) = head.split_whitespace().nth(1)
        && !second.starts_with('-')
        && second.len() <= 24
        && second
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Some(format!("{base} {second}"));
    }
    Some(base.chars().take(32).collect())
}

pub(super) fn parse_ssh_header(raw_title: &str, host_label: &str) -> (String, String) {
    let trimmed = raw_title.trim();
    if trimmed.is_empty() || trimmed == host_label {
        return ("ssh".to_string(), host_label.to_string());
    }
    // Typical remote prompt title: `deploy@prod-eu-01: ~/app` -> app `ssh`, subtitle `deploy@prod-eu-01 · ~/app`.
    if let Some((lhs, rhs)) = trimmed.split_once(':')
        && lhs.contains('@')
    {
        let dir = rhs.trim();
        let sub = if dir.is_empty() {
            host_label.to_string()
        } else {
            format!("{host_label} · {dir}")
        };
        return ("ssh".to_string(), sub);
    }
    if let Some(app) = infer_app_from_title(trimmed)
        && !app.eq_ignore_ascii_case(host_label)
        && !is_idle_shell(&app)
    {
        return (app, host_label.to_string());
    }
    ("ssh".to_string(), host_label.to_string())
}

pub(super) fn is_idle_shell(app: &str) -> bool {
    matches!(
        app.to_ascii_lowercase().as_str(),
        "zsh" | "bash" | "sh" | "fish" | "pwsh" | "powershell" | "cmd" | "nushell" | "nu" | "shell" | "ssh"
    )
}

pub(super) fn app_badge_icon(app: &str, kind: SessionKind) -> &'static str {
    let first = app
        .split_whitespace()
        .next()
        .unwrap_or(app)
        .to_ascii_lowercase();
    match first.as_str() {
        "ssh" | "sftp" | "scp" | "mosh" => "⇄",
        "nvim" | "vim" | "vi" | "nano" | "hx" | "helix" | "emacs" => "vi",
        "cargo" | "rustc" | "rustup" => "rs",
        "docker" | "podman" | "nerdctl" => "dk",
        "git" | "lazygit" | "gh" => "gt",
        "python" | "python3" | "uv" | "pytest" | "ipython" => "py",
        "node" | "npm" | "pnpm" | "yarn" | "bun" | "deno" => "js",
        "go" => "go",
        "kubectl" | "k9s" | "helm" => "k8",
        "htop" | "btop" | "top" | "glances" => "◷",
        _ if kind == SessionKind::Ssh => "⇄",
        _ => ">_",
    }
}

/// Accumulate sub-step scroll deltas (pixels or fractional lines) with immediate reset on
/// direction reversal so changing scroll direction never has to burn through stale opposite-sign
/// remainder.
pub(super) fn accumulate_scroll_step(remainder: &mut f32, delta: f32, step_size: f32) -> i32 {
    if !delta.is_finite() || delta == 0.0 || step_size <= 0.0 {
        return 0;
    }
    if (*remainder > 0.0 && delta < 0.0) || (*remainder < 0.0 && delta > 0.0) {
        *remainder = 0.0;
    }
    *remainder += delta;
    let steps = (*remainder / step_size).trunc() as i32;
    *remainder -= steps as f32 * step_size;
    steps
}

/// Derive a concise environment badge (`PROD`, `STAGING`, `DEV`, `QA`) from a saved host's tags
/// or color preset so high-risk SSH panes stand out at a glance.
pub(super) fn derive_env_badge(color: Option<&str>, tags: &[String]) -> Option<String> {
    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "prod" | "production" | "prd") {
            return Some("PROD".to_string());
        }
        if matches!(lower.as_str(), "staging" | "stage" | "stg") {
            return Some("STAGING".to_string());
        }
        if matches!(lower.as_str(), "dev" | "development") {
            return Some("DEV".to_string());
        }
        if matches!(lower.as_str(), "qa" | "test" | "testing") {
            return Some("QA".to_string());
        }
    }
    match color.map(|c| c.trim().to_ascii_lowercase()).as_deref() {
        Some("red") => Some("PROD".to_string()),
        Some("amber") => Some("STAGING".to_string()),
        Some("green") => Some("DEV".to_string()),
        _ => None,
    }
}

/// Target shell quoting family for safely escaping drag-and-dropped filesystem paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DropShellFamily {
    Posix,
    Fish,
    Nushell,
    PowerShell,
    CmdExe,
}

impl DropShellFamily {
    pub(super) fn detect(is_windows_local: bool, shell_label: &str) -> Self {
        let lower = shell_label.trim().to_ascii_lowercase();
        if lower == "fish" {
            Self::Fish
        } else if matches!(lower.as_str(), "nu" | "nushell") {
            Self::Nushell
        } else if is_windows_local {
            if matches!(lower.as_str(), "cmd" | "cmd.exe") {
                Self::CmdExe
            } else if matches!(lower.as_str(), "bash" | "sh" | "zsh" | "wsl" | "wsl.exe") {
                Self::Posix
            } else {
                Self::PowerShell
            }
        } else {
            Self::Posix
        }
    }
}

/// Safely shell-escape dropped filesystem paths for insertion at a terminal prompt.
#[cfg(test)]
pub(super) fn format_dropped_paths(
    paths: &[std::path::PathBuf],
    is_windows_local: bool,
) -> Option<String> {
    let family = if is_windows_local {
        DropShellFamily::PowerShell
    } else {
        DropShellFamily::Posix
    };
    format_dropped_paths_for_shell(paths, family)
}

pub(super) fn format_dropped_paths_for_shell(
    paths: &[std::path::PathBuf],
    shell: DropShellFamily,
) -> Option<String> {
    let mut parts = Vec::with_capacity(paths.len());
    for path in paths.iter().take(64) {
        let raw = path.to_string_lossy();
        let clean: String = raw
            .chars()
            .filter(|c| !c.is_control() && *c != '\0')
            .take(2048)
            .collect();
        if clean.is_empty() {
            continue;
        }
        match shell {
            DropShellFamily::PowerShell => {
                let needs_quote = clean.chars().any(|c| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '\\' | '/' | ':' | '.' | '_' | '-'))
                });
                if needs_quote {
                    // PowerShell treats ASCII `'` AND Unicode curly single quotes U+2018..=U+201B
                    // as single-quote string delimiters; double all of them to prevent breakout.
                    let mut escaped = String::with_capacity(clean.len() + 8);
                    for c in clean.chars() {
                        match c {
                            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                                escaped.push(c);
                                escaped.push(c);
                            }
                            other => escaped.push(other),
                        }
                    }
                    parts.push(format!("'{escaped}'"));
                } else {
                    parts.push(clean);
                }
            }
            DropShellFamily::CmdExe => {
                // `cmd.exe` does not treat `'` as a quote delimiter; use double quotes and strip
                // `"` and `%`/`!` (delayed expansion / env expansion) when quoting unsafe paths.
                let safe: String = clean
                    .chars()
                    .filter(|c| !matches!(c, '"' | '%' | '!'))
                    .collect();
                if safe.is_empty() {
                    continue;
                }
                let needs_quote = safe.chars().any(|c| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '\\' | '/' | ':' | '.' | '_' | '-'))
                });
                if needs_quote {
                    parts.push(format!("\"{safe}\""));
                } else {
                    parts.push(safe);
                }
            }
            DropShellFamily::Fish => {
                let needs_quote = clean.chars().any(|c| {
                    !(c.is_ascii_alphanumeric()
                        || matches!(c, '/' | '.' | '_' | '-' | '+' | ':' | '@'))
                });
                if needs_quote {
                    // In Fish single-quoted strings, `\` escapes `\` and `'`.
                    let escaped = clean.replace('\\', "\\\\").replace('\'', "\\'");
                    parts.push(format!("'{escaped}'"));
                } else {
                    parts.push(clean);
                }
            }
            DropShellFamily::Nushell => {
                let needs_quote = clean.chars().any(|c| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-' | ':'))
                });
                if needs_quote {
                    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
                    parts.push(format!("\"{escaped}\""));
                } else {
                    parts.push(clean);
                }
            }
            DropShellFamily::Posix => {
                let needs_quote = clean.chars().any(|c| {
                    !(c.is_ascii_alphanumeric()
                        || matches!(c, '/' | '.' | '_' | '-' | '+' | ':' | '@'))
                });
                if needs_quote {
                    parts.push(format!("'{}'", clean.replace('\'', "'\\''")));
                } else {
                    parts.push(clean);
                }
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

pub(super) fn format_inline_drop_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

pub(super) const SCROLLBAR_HIT_WIDTH: f32 = 14.0;
pub(super) const SCROLLBAR_PAD_Y: f32 = 4.0;
pub(super) const SCROLLBAR_MIN_THUMB_H: f32 = 28.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ScrollbarMetrics {
    pub(super) track_top: f32,
    pub(super) thumb_top: f32,
    pub(super) thumb_h: f32,
    pub(super) max_travel: f32,
}

/// Compute vertical scrollbar track and thumb geometry in local view coordinates (`0..view_h`).
/// Returns `None` when there is no scrollback history or the viewport is too short.
pub(super) fn compute_scrollbar_metrics(
    view_h: f32,
    rows: usize,
    history_size: usize,
    display_offset: usize,
) -> Option<ScrollbarMetrics> {
    if history_size == 0 || rows == 0 {
        return None;
    }
    let track_h = view_h - SCROLLBAR_PAD_Y * 2.0;
    if track_h < 16.0 {
        return None;
    }
    let total = (rows + history_size) as f32;
    let thumb_h =
        ((rows as f32 / total) * track_h).clamp(SCROLLBAR_MIN_THUMB_H.min(track_h), track_h);
    let max_travel = (track_h - thumb_h).max(0.0);
    let clamped_offset = display_offset.min(history_size);
    // `display_offset == 0` is the live bottom (`fraction == 1.0`); `history_size` is the top (`0.0`).
    let fraction = 1.0 - (clamped_offset as f32 / history_size as f32);
    let thumb_top = SCROLLBAR_PAD_Y + fraction * max_travel;
    Some(ScrollbarMetrics {
        track_top: SCROLLBAR_PAD_Y,
        thumb_top,
        thumb_h,
        max_travel,
    })
}

/// Convert a dragged `thumb_top` (local Y coordinate) back into a terminal `display_offset`.
pub(super) fn scrollbar_offset_for_thumb_top(
    metrics: ScrollbarMetrics,
    thumb_top: f32,
    history_size: usize,
) -> usize {
    if history_size == 0 || metrics.max_travel <= 0.0 {
        return 0;
    }
    let frac = ((thumb_top - metrics.track_top) / metrics.max_travel).clamp(0.0, 1.0);
    ((1.0 - frac) * history_size as f32)
        .round()
        .clamp(0.0, history_size as f32) as usize
}

/// Convert a UTF-16 code-unit offset inside `text` to the nearest valid UTF-8 byte boundary
/// (never splitting a multi-byte UTF-8 character or a UTF-16 surrogate pair).
pub(super) fn utf16_offset_to_utf8(text: &str, utf16_offset: usize) -> usize {
    let mut u16_pos = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        if u16_pos >= utf16_offset {
            return byte_idx;
        }
        let next_u16 = u16_pos + ch.len_utf16();
        if utf16_offset < next_u16 {
            // Offset landed inside a surrogate pair; clamp to the start of this scalar value.
            return byte_idx;
        }
        u16_pos = next_u16;
    }
    text.len()
}

/// Convert a UTF-16 code-unit range inside `text` to a valid `(utf8_range, adjusted_utf16_range)`
/// clamped to UTF-8 scalar boundaries.
pub(super) fn utf16_range_to_utf8(
    text: &str,
    range_utf16: Range<usize>,
) -> (Range<usize>, Range<usize>) {
    let total_u16 = text.encode_utf16().count();
    let req_start = range_utf16.start.min(total_u16);
    let req_end = range_utf16.end.min(total_u16).max(req_start);
    let start_b = utf16_offset_to_utf8(text, req_start);
    let end_b = utf16_offset_to_utf8(text, req_end).max(start_b);
    let adj_start = text[..start_b].encode_utf16().count();
    let adj_end = text[..end_b].encode_utf16().count();
    (start_b..end_b, adj_start..adj_end)
}

#[cfg(test)]
mod pane_header_tests {
    use super::*;

    #[test]
    fn infers_windows_and_unix_apps_cleanly() {
        assert_eq!(
            infer_app_from_title(r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe")
                .as_deref(),
            Some("powershell")
        );
        assert_eq!(
            infer_app_from_title("docker compose up").as_deref(),
            Some("docker compose")
        );
        assert_eq!(infer_app_from_title("~/Repositories/fjord"), None);
        assert_eq!(infer_app_from_title("/usr/local/bin"), None);
        assert!(is_windows_exe_path(
            r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        assert!(!is_windows_exe_path(r"C:\Users\Alice\gpu_worker"));
    }

    #[test]
    fn parses_ssh_titles_and_icons() {
        assert_eq!(
            parse_ssh_header("deploy@prod-eu-01: /var/www", "deploy@prod-eu-01"),
            ("ssh".to_string(), "deploy@prod-eu-01 · /var/www".to_string())
        );
        assert_eq!(
            parse_ssh_header("nvim nginx.conf", "deploy@prod-eu-01"),
            ("nvim".to_string(), "deploy@prod-eu-01".to_string())
        );
        assert_eq!(app_badge_icon("docker compose", SessionKind::Local), "dk");
        assert_eq!(app_badge_icon("cargo test", SessionKind::Local), "rs");
        assert_eq!(app_badge_icon("zsh", SessionKind::Local), ">_");
        assert_eq!(app_badge_icon("ssh", SessionKind::Ssh), "⇄");
    }

    #[test]
    fn formats_dropped_paths_safely_for_posix_and_powershell() {
        let paths = vec![
            std::path::PathBuf::from("/Users/alice/simple.txt"),
            std::path::PathBuf::from("/Users/alice/My Project/it's here.rs"),
        ];
        assert_eq!(
            format_dropped_paths(&paths, false).as_deref(),
            Some("/Users/alice/simple.txt '/Users/alice/My Project/it'\\''s here.rs'")
        );

        let win_paths = vec![std::path::PathBuf::from(
            r"C:\Users\Alexander Vikman\it's a file.txt",
        )];
        assert_eq!(
            format_dropped_paths(&win_paths, true).as_deref(),
            Some(r"'C:\Users\Alexander Vikman\it''s a file.txt'")
        );

        // Paths containing control characters / newlines are sanitized so drops never execute commands.
        let evil = vec![std::path::PathBuf::from("/tmp/foo\nrm -rf /")];
        assert_eq!(
            format_dropped_paths(&evil, false).as_deref(),
            Some("'/tmp/foorm -rf /'")
        );
    }

    #[test]
    fn scroll_accumulator_resets_immediately_on_direction_reversal_and_keeps_fractional_notches() {
        let mut rem = 0.0f32;
        // Three 0.4-line wheel notches accumulate to 1 line instead of all rounding to 0.
        assert_eq!(accumulate_scroll_step(&mut rem, 0.4, 1.0), 0);
        assert_eq!(accumulate_scroll_step(&mut rem, 0.4, 1.0), 0);
        assert_eq!(accumulate_scroll_step(&mut rem, 0.4, 1.0), 1);

        // Direction reversal clears opposite-sign remainder immediately (no deadzone).
        let mut px_rem = 0.0f32;
        assert_eq!(accumulate_scroll_step(&mut px_rem, -14.0, 18.0), 0);
        assert_eq!(accumulate_scroll_step(&mut px_rem, 18.0, 18.0), 1);
    }

    #[test]
    fn snap_px_ceil_aligns_fractional_hidpi_rows_to_exact_physical_pixels() {
        // At 150% Windows DPI, 17.1 logical px = 25.65 physical px -> snaps upward to 26 physical px.
        let snapped = f32::from(snap_px_ceil(px(17.1), 1.5));
        assert!((snapped * 1.5 - 26.0).abs() < 1e-4);
        assert!(snapped >= 17.1);

        // At 200% Retina DPI, 17.1 logical px = 34.2 physical px -> snaps upward to 35 physical px (17.5 pt).
        let retina = f32::from(snap_px_ceil(px(17.1), 2.0));
        assert!((retina - 17.5).abs() < 1e-4);
    }

    #[test]
    fn scrollbar_metrics_map_bottom_top_and_drag_positions() {
        assert!(compute_scrollbar_metrics(400.0, 24, 0, 0).is_none());

        let m_bottom = compute_scrollbar_metrics(408.0, 24, 240, 0).unwrap();
        assert!((m_bottom.thumb_top + m_bottom.thumb_h - (408.0 - SCROLLBAR_PAD_Y)).abs() < 0.01);
        assert_eq!(
            scrollbar_offset_for_thumb_top(m_bottom, m_bottom.thumb_top, 240),
            0
        );

        let m_top = compute_scrollbar_metrics(408.0, 24, 240, 240).unwrap();
        assert!((m_top.thumb_top - SCROLLBAR_PAD_Y).abs() < 0.01);
        assert_eq!(
            scrollbar_offset_for_thumb_top(m_top, m_top.thumb_top, 240),
            240
        );

        let mid_y = m_top.track_top + m_top.max_travel * 0.5;
        assert_eq!(scrollbar_offset_for_thumb_top(m_top, mid_y, 240), 120);
    }

    #[test]
    fn utf16_range_to_utf8_handles_multibyte_and_surrogate_pairs_safely() {
        // 'a' (1 u16, 1B), 'ö' (1 u16, 2B), '🚀' (2 u16, 4B), '日' (1 u16, 3B)
        let s = "aö🚀日";
        assert_eq!(utf16_offset_to_utf8(s, 0), 0);
        assert_eq!(utf16_offset_to_utf8(s, 1), 1);
        assert_eq!(utf16_offset_to_utf8(s, 2), 3);
        // UTF-16 offset 3 lands mid-surrogate of '🚀' -> clamps cleanly to '🚀' start (byte 3).
        assert_eq!(utf16_offset_to_utf8(s, 3), 3);
        assert_eq!(utf16_offset_to_utf8(s, 4), 7);
        assert_eq!(utf16_offset_to_utf8(s, 5), s.len());
        assert_eq!(utf16_offset_to_utf8(s, 99), s.len());

        let (utf8_r, adj_u16) = utf16_range_to_utf8(s, 1..4);
        assert_eq!(&s[utf8_r], "ö🚀");
        assert_eq!(adj_u16, 1..4);

        // Surrogate-splitting range clamps cleanly without panicking.
        let (utf8_mid, adj_mid) = utf16_range_to_utf8(s, 3..5);
        assert_eq!(&s[utf8_mid], "🚀日");
        assert_eq!(adj_mid, 2..5);
    }

    #[test]
    fn formats_dropped_paths_safely_for_fish_powershell_unicode_quotes_and_cmd() {
        use std::path::PathBuf;

        // Fish treats backslash before single quote as an escape inside single quotes.
        let fish_path = PathBuf::from(r"/tmp/a\';id;#");
        let fish_out = format_dropped_paths_for_shell(&[fish_path], DropShellFamily::Fish);
        assert_eq!(fish_out.as_deref(), Some(r"'/tmp/a\\\';id;#'"));

        // PowerShell treats Unicode curly single quotes U+2018..U+201B as string delimiters.
        let ps_path = PathBuf::from("C:\\tmp\\a\u{2019};calc;\u{2018}.txt");
        let ps_out = format_dropped_paths_for_shell(&[ps_path], DropShellFamily::PowerShell);
        assert_eq!(
            ps_out.as_deref(),
            Some("'C:\\tmp\\a\u{2019}\u{2019};calc;\u{2018}\u{2018}.txt'")
        );

        // cmd.exe does not treat single quotes as delimiters; wrap in double quotes and strip `"` / `%` / `!`.
        let cmd_path = PathBuf::from("C:\\tmp\\a & calc.exe %TEMP%\"!x!");
        let cmd_out = format_dropped_paths_for_shell(&[cmd_path], DropShellFamily::CmdExe);
        assert_eq!(cmd_out.as_deref(), Some("\"C:\\tmp\\a & calc.exe TEMPx\""));
    }
}
