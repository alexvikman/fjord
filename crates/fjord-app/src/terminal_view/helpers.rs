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

/// Safely shell-escape dropped filesystem paths for insertion at a terminal prompt.
pub(super) fn format_dropped_paths(paths: &[std::path::PathBuf], is_windows_local: bool) -> Option<String> {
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
        if is_windows_local {
            let needs_quote = clean.chars().any(|c| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '\'' | '"'
                            | '$'
                            | '`'
                            | '&'
                            | '|'
                            | ';'
                            | '('
                            | ')'
                            | '{'
                            | '}'
                            | '#'
                            | '@'
                    )
            });
            if needs_quote {
                parts.push(format!("'{}'", clean.replace('\'', "''")));
            } else {
                parts.push(clean);
            }
        } else {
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
    (!parts.is_empty()).then(|| parts.join(" "))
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
}
