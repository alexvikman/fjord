//! Pure SFTP view helpers: breadcrumbs, file-type icons, sorting, type-ahead matching, date formatting, and log text selection.

use super::*;


/// Format a completed transfer's size, duration, and average throughput (e.g. `2.8 MB in 0.5s · 5.6 MB/s`).
pub(super) fn format_transfer_stats(bytes: u64, elapsed_ms: u64) -> String {
    let elapsed_secs = elapsed_ms as f64 / 1000.0;
    let shown_secs = elapsed_secs.max(0.1);
    if bytes > 0 && elapsed_ms > 0 {
        let bps = (bytes as f64 / elapsed_secs).round().max(1.0) as u64;
        format!(
            "{} in {:.1}s · {}/s",
            format_bytes(bytes),
            shown_secs,
            format_bytes(bps)
        )
    } else {
        format!("{} in {:.1}s", format_bytes(bytes), shown_secs)
    }
}

pub(super) const MAX_NAV_HISTORY: usize = 64;

/// Push `item` onto a navigation history stack, skipping consecutive duplicates and capping
/// length at `MAX_NAV_HISTORY` by evicting the oldest entry.
pub(super) fn push_history_capped<T: PartialEq>(stack: &mut Vec<T>, item: T) {
    if stack.last().is_some_and(|last| last == &item) {
        return;
    }
    if stack.len() >= MAX_NAV_HISTORY {
        stack.remove(0);
    }
    stack.push(item);
}

pub(super) type CrumbList<T> = Vec<(String, T)>;

/// Build `(visible_breadcrumbs, full_ancestors_leaf_first)` for a POSIX remote path.
/// When inside `home` (e.g. `/home/forge/app/storage` with home `/home/forge`), the visible
/// breadcrumb bar starts cleanly at the home folder (`forge › app › storage`) while
/// `full_ancestors` preserves the entire chain all the way up to `/` for the dropdown menu.
pub(super) fn build_remote_breadcrumbs(
    path: &str,
    home: Option<&str>,
) -> (CrumbList<String>, CrumbList<String>) {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." {
        let label = home
            .and_then(|h| h.rsplit('/').find(|s| !s.is_empty()))
            .unwrap_or("~")
            .to_string();
        let target = home.unwrap_or(".").to_string();
        return (vec![(label.clone(), target.clone())], vec![(label, target)]);
    }
    let normalized = if trimmed == "/" {
        "/".to_string()
    } else {
        trimmed.trim_end_matches('/').to_string()
    };

    let mut full: Vec<(String, String)> = Vec::new();
    if normalized.starts_with('/') {
        full.push(("/".to_string(), "/".to_string()));
        let mut acc = String::new();
        for seg in normalized.split('/').filter(|s| !s.is_empty()) {
            acc.push('/');
            acc.push_str(seg);
            full.push((seg.to_string(), acc.clone()));
        }
    } else {
        let mut acc = String::new();
        for seg in normalized.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            full.push((seg.to_string(), acc.clone()));
        }
    }

    let visible = if let Some(home_raw) = home {
        let home_norm = home_raw.trim_end_matches('/');
        if !home_norm.is_empty()
            && let Some(home_idx) = full.iter().position(|(_, p)| p == home_norm)
        {
            full[home_idx..].to_vec()
        } else {
            full.clone()
        }
    } else {
        full.clone()
    };

    let mut ancestors = full;
    ancestors.reverse();
    (visible, ancestors)
}

/// Build `(visible_breadcrumbs, full_ancestors_leaf_first)` for a local filesystem path.
pub(super) fn build_local_breadcrumbs(
    path: &Path,
    home: Option<&Path>,
) -> (CrumbList<PathBuf>, CrumbList<PathBuf>) {
    let mut full: Vec<(String, PathBuf)> = Vec::new();
    let mut acc = PathBuf::new();
    for comp in path.components() {
        acc.push(comp.as_os_str());
        let label = match comp {
            std::path::Component::RootDir => "/".to_string(),
            std::path::Component::Prefix(p) => p.as_os_str().to_string_lossy().into_owned(),
            std::path::Component::Normal(n) => n.to_string_lossy().into_owned(),
            std::path::Component::CurDir => ".".to_string(),
            std::path::Component::ParentDir => "..".to_string(),
        };
        // On Windows, merge `C:` + `\` into a single `C:\` root segment.
        if label == "/"
            && let Some((prev_label, prev_path)) = full.last_mut()
            && prev_label.ends_with(':')
        {
            prev_label.push('\\');
            *prev_path = acc.clone();
            continue;
        }
        full.push((label, acc.clone()));
    }
    if full.is_empty() {
        full.push((".".to_string(), path.to_path_buf()));
    }

    let visible = if let Some(home_path) = home {
        if let Some(home_idx) = full.iter().position(|(_, p)| p == home_path) {
            full[home_idx..].to_vec()
        } else {
            full.clone()
        }
    } else {
        full.clone()
    };

    let mut ancestors = full;
    ancestors.reverse();
    (visible, ancestors)
}

pub(super) fn current_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

pub(super) fn file_mtime_size(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    // Use symlink_metadata so a swapped symlink inside a preview dir can never redirect auto-upload.
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

pub(super) fn format_eta_seconds(secs: u64) -> String {
    if secs < 60 {
        format!("~{}s", secs.max(1))
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("~{m}m")
        } else {
            format!("~{m}m {s:02}s")
        }
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("~{h}h {m:02}m")
    }
}

pub(super) type LocalWalkFile = (PathBuf, Vec<String>, u64, Option<u64>);

/// Breadth-first streaming local directory walk (never following symlinks) that emits each
/// directory's regular files immediately via `on_dir_batch(rel_dir, files)` so upload workers
/// start transferring without waiting for the entire tree scan to finish. Returns the list of
/// empty directories encountered (so callers can preserve empty directories remotely).
pub(super) fn walk_local_tree_streaming<F>(
    roots: Vec<(PathBuf, String)>,
    cancel: &AtomicBool,
    mut on_dir_batch: F,
) -> (usize, Vec<Vec<String>>)
where
    F: FnMut(&[String], Vec<LocalWalkFile>) -> bool,
{
    let mut pending: VecDeque<(PathBuf, Vec<String>, usize)> = VecDeque::new();
    for (dir_path, safe_root) in roots {
        pending.push_back((dir_path, vec![safe_root], 0));
    }
    let mut total_files = 0usize;
    let mut empty_dirs: Vec<Vec<String>> = Vec::new();

    while let Some((dir_path, rel_prefix, depth)) = pending.pop_front() {
        if cancel.load(Ordering::Acquire) || total_files >= MAX_LOCAL_WALK_ENTRIES {
            break;
        }
        if depth > MAX_LOCAL_WALK_DEPTH {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut batch_files = Vec::new();
        let mut has_any_child = false;
        for entry in rd.flatten() {
            if cancel.load(Ordering::Acquire) || total_files >= MAX_LOCAL_WALK_ENTRIES {
                break;
            }
            let path = entry.path();
            let Ok(lmeta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if lmeta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(safe) = validate_remote_entry_name(name) else {
                continue;
            };
            let mut rel = rel_prefix.clone();
            rel.push(safe);
            if lmeta.is_dir() {
                has_any_child = true;
                if depth < MAX_LOCAL_WALK_DEPTH {
                    pending.push_back((path, rel, depth + 1));
                }
            } else if lmeta.is_file() {
                has_any_child = true;
                let mtime = lmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                batch_files.push((path, rel, lmeta.len(), mtime));
                total_files += 1;
            }
        }
        if !has_any_child && empty_dirs.len() < MAX_LOCAL_WALK_ENTRIES {
            empty_dirs.push(rel_prefix.clone());
        }
        if !on_dir_batch(&rel_prefix, batch_files) {
            break;
        }
    }

    (total_files, empty_dirs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileIconKind {
    Spreadsheet,
    Code,
    Config,
    Shell,
    Pdf,
    Archive,
    Image,
    Document,
    Generic,
}

/// Zero-allocation classification of both icon kind and human-readable file type label.
pub(super) fn classify_file_icon_and_kind(
    name: &str,
    is_dir: bool,
    is_symlink: bool,
) -> (FileIconKind, &'static str) {
    if is_symlink {
        return (
            FileIconKind::Generic,
            if is_dir { "Folder Alias" } else { "Alias" },
        );
    }
    if is_dir {
        return (FileIconKind::Generic, "Folder");
    }

    if name.eq_ignore_ascii_case(".env")
        || (name.len() > 5 && name.as_bytes()[..5].eq_ignore_ascii_case(b".env."))
        || name.eq_ignore_ascii_case(".gitignore")
        || name.eq_ignore_ascii_case(".gitattributes")
        || name.eq_ignore_ascii_case(".htaccess")
        || name.eq_ignore_ascii_case(".bashrc")
        || name.eq_ignore_ascii_case(".zshrc")
        || name.eq_ignore_ascii_case(".profile")
        || name.eq_ignore_ascii_case(".npmrc")
        || name.eq_ignore_ascii_case(".editorconfig")
        || name.eq_ignore_ascii_case("dockerfile")
        || name.eq_ignore_ascii_case("makefile")
    {
        return (FileIconKind::Config, "Configuration");
    }

    let Some((_, raw_ext)) = name.rsplit_once('.') else {
        return (FileIconKind::Generic, "File");
    };
    if raw_ext.is_empty() || raw_ext.len() > 16 || !raw_ext.is_ascii() {
        return (FileIconKind::Generic, "File");
    }
    let mut ext_buf = [0u8; 16];
    for (dst, &src) in ext_buf.iter_mut().zip(raw_ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let ext = &ext_buf[..raw_ext.len()];
    match ext {
        b"csv" | b"tsv" => (FileIconKind::Spreadsheet, "CSV File"),
        b"xlsx" | b"xls" | b"ods" | b"numbers" => (FileIconKind::Spreadsheet, "Spreadsheet"),
        b"rs" | b"ts" | b"tsx" | b"js" | b"jsx" | b"mjs" | b"cjs" | b"php" | b"py" | b"go"
        | b"rb" | b"java" | b"c" | b"cpp" | b"cc" | b"h" | b"hpp" | b"swift" | b"kt" | b"vue"
        | b"svelte" | b"html" | b"htm" | b"css" | b"scss" | b"sass" | b"less" | b"sql"
        | b"graphql" => (FileIconKind::Code, "Source Code"),
        b"json" | b"toml" | b"yaml" | b"yml" | b"xml" | b"ini" | b"conf" | b"cfg" | b"env"
        | b"lock" | b"properties" | b"plist" => (FileIconKind::Config, "Configuration"),
        b"sh" | b"bash" | b"zsh" | b"fish" | b"ps1" | b"bat" | b"cmd" => {
            (FileIconKind::Shell, "Shell Script")
        }
        b"pdf" => (FileIconKind::Pdf, "PDF Document"),
        b"zip" | b"tar" | b"gz" | b"tgz" | b"bz2" | b"xz" | b"7z" | b"rar" | b"dmg" | b"pkg"
        | b"deb" | b"rpm" | b"iso" => (FileIconKind::Archive, "Archive"),
        b"png" | b"jpg" | b"jpeg" | b"gif" | b"webp" | b"svg" | b"ico" | b"bmp" | b"heic"
        | b"avif" | b"tif" | b"tiff" => (FileIconKind::Image, "Image"),
        b"md" | b"markdown" | b"txt" | b"log" | b"rtf" | b"doc" | b"docx" => {
            (FileIconKind::Document, "Document")
        }
        _ => (FileIconKind::Generic, "File"),
    }
}

pub(super) fn classify_file_icon(name: &str) -> FileIconKind {
    classify_file_icon_and_kind(name, false, false).0
}

/// Crisp 16x15 GPU-painted folder and file-type icons for SFTP file lists and menus.
pub(super) fn render_entry_icon(
    name: &str,
    is_dir: bool,
    is_symlink: bool,
    is_dark: bool,
    on_accent_bg: bool,
) -> AnyElement {
    let kind = if is_dir {
        FileIconKind::Generic
    } else {
        classify_file_icon(name)
    };
    canvas(
        |_bounds, _window, _cx| {},
        move |bounds, _, window, _cx| {
            paint_entry_icon(
                bounds.origin.x,
                bounds.origin.y,
                kind,
                is_dir,
                is_symlink,
                is_dark,
                on_accent_bg,
                window,
            );
        },
    )
    .flex_none()
    .w(px(16.0))
    .h(px(15.0))
    .into_any_element()
}

/// Directly paint a 16x15 folder or file-type icon at `(x0, y0)` inside an existing paint pass.
#[allow(clippy::too_many_arguments)]
pub(super) fn paint_entry_icon(
    x0: Pixels,
    y0: Pixels,
    kind: FileIconKind,
    is_dir: bool,
    is_symlink: bool,
    is_dark: bool,
    on_accent_bg: bool,
    window: &mut Window,
) {
    let paint_rect = |window: &mut Window, x: f32, y: f32, w: f32, h: f32, r: f32, bg: Hsla| {
        window.paint_quad(gpui::quad(
            Bounds::new(point(x0 + px(x), y0 + px(y)), size(px(w), px(h))),
            px(r),
            bg,
            px(0.0),
            gpui::transparent_black(),
            gpui::BorderStyle::Solid,
        ));
    };
    let paint_bordered = |window: &mut Window,
                          x: f32,
                          y: f32,
                          w: f32,
                          h: f32,
                          r: f32,
                          bg: Hsla,
                          border: Hsla| {
        window.paint_quad(gpui::quad(
            Bounds::new(point(x0 + px(x), y0 + px(y)), size(px(w), px(h))),
            px(r),
            bg,
            px(1.0),
            border,
            gpui::BorderStyle::Solid,
        ));
    };

    if is_dir {
        let tab_bg: Hsla = if on_accent_bg {
            rgb(0xdbeafe).into()
        } else if is_dark {
            rgb(0x3b82f6).into()
        } else {
            rgb(0x4ba3ee).into()
        };
        let body_bg: Hsla = if on_accent_bg {
            rgb(0x93c5fd).into()
        } else if is_dark {
            rgb(0x60a5fa).into()
        } else {
            rgb(0x69bdf9).into()
        };
        let body_border: Hsla = if on_accent_bg {
            rgb(0xeff6ff).into()
        } else if is_dark {
            rgb(0x3b82f6).into()
        } else {
            rgb(0x479ae4).into()
        };
        paint_rect(window, 1.0, 1.5, 6.5, 3.0, 1.5, tab_bg);
        paint_bordered(window, 0.5, 3.5, 14.5, 10.0, 2.0, body_bg, body_border);
    } else if kind == FileIconKind::Shell {
        let shell_border: Hsla = if on_accent_bg {
            rgba(0xffffff99).into()
        } else {
            rgb(0x334155).into()
        };
        paint_bordered(
            window,
            1.0,
            1.25,
            13.5,
            12.5,
            2.5,
            rgb(0x1e2430).into(),
            shell_border,
        );
        paint_rect(window, 3.5, 6.5, 3.5, 2.0, 0.5, rgb(0x10b981).into());
        paint_rect(window, 8.5, 6.75, 4.0, 1.5, 0.5, rgb(0xe2e8f0).into());
    } else {
        let page_bg: Hsla = if is_dark {
            rgb(0x232834).into()
        } else {
            rgb(0xffffff).into()
        };
        let page_border: Hsla = if on_accent_bg {
            rgba(0xffffffaa).into()
        } else if is_dark {
            rgb(0x475569).into()
        } else {
            rgb(0xcbd5e1).into()
        };
        let muted_line: Hsla = if is_dark {
            rgb(0x64748b).into()
        } else {
            rgb(0x94a3b8).into()
        };

        let accent_bar: Hsla = match kind {
            FileIconKind::Spreadsheet => {
                if is_dark { rgb(0x22c55e) } else { rgb(0x16a34a) }.into()
            }
            FileIconKind::Code => {
                if is_dark { rgb(0x60a5fa) } else { rgb(0x2563eb) }.into()
            }
            FileIconKind::Config => {
                if is_dark { rgb(0xf59e0b) } else { rgb(0xd97706) }.into()
            }
            FileIconKind::Pdf => {
                if is_dark { rgb(0xf87171) } else { rgb(0xdc2626) }.into()
            }
            FileIconKind::Archive => {
                if is_dark { rgb(0xd97706) } else { rgb(0xb45309) }.into()
            }
            FileIconKind::Image => {
                if is_dark { rgb(0xc084fc) } else { rgb(0x9333ea) }.into()
            }
            FileIconKind::Document => {
                if is_dark { rgb(0x94a3b8) } else { rgb(0x64748b) }.into()
            }
            FileIconKind::Generic | FileIconKind::Shell => {
                if is_dark { rgb(0x475569) } else { rgb(0xcbd5e1) }.into()
            }
        };

        paint_bordered(window, 1.75, 0.25, 12.5, 14.5, 2.0, page_bg, page_border);
        paint_rect(window, 2.75, 1.25, 10.5, 2.25, 0.5, accent_bar);

        match kind {
            FileIconKind::Spreadsheet => {
                paint_rect(window, 4.0, 5.25, 3.5, 2.0, 0.4, accent_bar);
                paint_rect(window, 8.75, 5.25, 3.5, 2.0, 0.4, accent_bar.opacity(0.55));
                paint_rect(window, 4.0, 8.75, 3.5, 2.0, 0.4, accent_bar.opacity(0.75));
                paint_rect(window, 8.75, 8.75, 3.5, 2.0, 0.4, accent_bar.opacity(0.4));
            }
            FileIconKind::Code => {
                paint_rect(window, 4.0, 5.25, 6.0, 1.5, 0.4, accent_bar);
                paint_rect(window, 6.0, 8.25, 5.5, 1.5, 0.4, muted_line);
                paint_rect(window, 4.0, 11.25, 4.5, 1.5, 0.4, accent_bar.opacity(0.75));
            }
            FileIconKind::Config => {
                paint_rect(window, 4.0, 5.25, 7.5, 1.5, 0.4, accent_bar);
                paint_rect(window, 4.0, 8.25, 5.5, 1.5, 0.4, muted_line);
                paint_rect(window, 4.0, 11.25, 6.5, 1.5, 0.4, muted_line);
            }
            FileIconKind::Pdf => {
                paint_rect(window, 4.0, 5.25, 7.5, 1.5, 0.4, accent_bar);
                paint_rect(window, 4.0, 8.25, 6.0, 1.5, 0.4, muted_line);
                paint_rect(window, 4.0, 11.25, 5.0, 1.5, 0.4, muted_line);
            }
            FileIconKind::Archive => {
                paint_rect(window, 6.75, 5.0, 2.5, 7.0, 1.0, accent_bar.opacity(0.85));
            }
            FileIconKind::Image => {
                paint_rect(window, 4.0, 5.0, 3.0, 3.0, 1.5, accent_bar);
                paint_rect(window, 4.0, 9.5, 7.5, 2.5, 1.0, accent_bar.opacity(0.55));
            }
            FileIconKind::Document | FileIconKind::Generic | FileIconKind::Shell => {
                paint_rect(window, 4.0, 5.25, 7.5, 1.5, 0.4, muted_line);
                paint_rect(window, 4.0, 8.25, 7.5, 1.5, 0.4, muted_line);
                paint_rect(window, 4.0, 11.25, 5.0, 1.5, 0.4, muted_line.opacity(0.75));
            }
        }
    }

    if is_symlink {
        let badge_bg: Hsla = if is_dark {
            rgb(0x1f2937).into()
        } else {
            rgb(0xffffff).into()
        };
        let badge_border: Hsla = if is_dark {
            rgb(0x64748b).into()
        } else {
            rgb(0x9ca3af).into()
        };
        let arrow: Hsla = if is_dark {
            rgb(0xe2e8f0).into()
        } else {
            rgb(0x111827).into()
        };
        paint_bordered(window, 9.0, 8.0, 7.0, 7.0, 2.0, badge_bg, badge_border);
        paint_rect(window, 11.2, 10.2, 3.0, 1.2, 0.3, arrow);
        paint_rect(window, 13.0, 10.2, 1.2, 3.0, 0.3, arrow);
    }
}

pub(super) fn truncate_menu_name(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(raw);
    let count = clean.chars().count();
    if count <= max_chars {
        clean
    } else {
        let mut out: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Zero-allocation ASCII case-insensitive prefix check with Unicode fallback.
#[inline]
fn starts_with_ci(name: &str, query_lower: &str) -> bool {
    if query_lower.is_ascii() {
        let nb = name.as_bytes();
        let qb = query_lower.as_bytes();
        nb.len() >= qb.len() && nb[..qb.len()].eq_ignore_ascii_case(qb)
    } else {
        name.to_lowercase().starts_with(query_lower)
    }
}

pub(super) fn find_type_ahead_match(names: &[&str], query: &str, current_idx: Option<usize>) -> Option<usize> {
    if names.is_empty() || query.is_empty() {
        return None;
    }

    // Standard case-insensitive prefix search (e.g. "de" -> "Desktop", "spä" -> "Spärrlista...").
    if let Some(idx) = names.iter().position(|name| starts_with_ci(name, query)) {
        return Some(idx);
    }

    // Repeated identical character (e.g. "d", "dd", "ddd") cycles through entries starting with it
    // when no entry literally begins with the repeated prefix.
    let mut chars = query.chars();
    if let Some(first) = chars.next()
        && query.chars().count() > 1
        && chars.all(|c| c == first)
    {
        let mut prefix_buf = [0u8; 4];
        let prefix = first.encode_utf8(&mut prefix_buf);
        let start = current_idx.map_or(0, |i| (i + 1) % names.len());
        for offset in 0..names.len() {
            let idx = (start + offset) % names.len();
            if starts_with_ci(names[idx], prefix) {
                return Some(idx);
            }
        }
    }

    // Convenience fallback: allow jumping to hidden dotfiles (e.g. "env" -> ".env") when no
    // regular entry matched from index 0.
    if !query.starts_with('.') {
        return names.iter().position(|name| {
            name.strip_prefix('.')
                .is_some_and(|rest| starts_with_ci(rest, query))
        });
    }

    None
}

pub(super) fn reveal_in_os_file_manager(path: &Path) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    if !canonical.is_absolute() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg("--")
            .arg(&canonical)
            .spawn();
    }
    #[cfg(windows)]
    {
        let explorer = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("explorer.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
        let display = canonical.to_string_lossy();
        // `explorer.exe /select,` splits on commas; if the filename contains `,`, open its parent folder safely.
        if display.contains(',') {
            let parent = canonical.parent().unwrap_or(&canonical);
            let _ = std::process::Command::new(explorer).arg(parent).spawn();
        } else {
            let _ = std::process::Command::new(explorer)
                .arg(format!("/select,{display}"))
                .spawn();
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = canonical.parent().unwrap_or(&canonical);
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

/// Safely create nested directories under `root` component-by-component, rejecting any
/// symlinked intermediate directory or escape outside `root`.
pub(super) fn ensure_confined_dir_nofollow(
    root: &Path,
    rel_components: &[String],
) -> Result<(PathBuf, bool), String> {
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|e| format!("Could not resolve destination root: {e}"))?;
    let mut cur = canonical_root.clone();
    let mut created_any = false;
    for seg in rel_components {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains(['/', '\\', '\0'])
        {
            return Err(format!("Refusing unsafe directory segment `{seg}`"));
        }
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "Refusing symlinked or non-directory download target: {}",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)
                    .map_err(|e| format!("Could not create directory {}: {e}", cur.display()))?;
                created_any = true;
            }
            Err(err) => {
                return Err(format!("Could not inspect {}: {err}", cur.display()));
            }
        }
    }
    let canonical_dest = std::fs::canonicalize(&cur)
        .map_err(|e| format!("Could not verify destination directory: {e}"))?;
    if !canonical_dest.starts_with(&canonical_root) {
        return Err("Refusing destination directory escaping download root".to_string());
    }
    Ok((canonical_dest, created_any))
}

pub(super) const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

pub(super) fn format_sftp_calendar_parts(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    date_format: &str,
) -> String {
    if date_format == "iso" {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
    } else {
        let mon = SHORT_MONTHS
            .get(month.saturating_sub(1) as usize)
            .copied()
            .unwrap_or("Jan");
        format!("{day} {mon} {year:04} at {hour:02}:{minute:02}")
    }
}

pub(super) fn format_sftp_mtime(mtime: Option<u64>, date_format: &str) -> String {
    let Some(secs) = mtime else {
        return "—".to_string();
    };
    let (year, month, day, hour, minute) = native_menu::local_calendar_parts(secs);
    format_sftp_calendar_parts(year, month, day, hour, minute, date_format)
}

pub(super) fn entry_kind_label(name: &str, is_dir: bool, is_symlink: bool) -> &'static str {
    classify_file_icon_and_kind(name, is_dir, is_symlink).1
}

/// Fast lowercase key: uses SIMD-friendly ASCII fast path without full Unicode case tables.
#[inline]
fn lowercase_sort_key(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
    }
}

/// Zero-allocation ASCII case-insensitive ordering used as tie-breaker for Size/Modified/Kind sorts.
#[inline]
fn cmp_name_ci(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        a.bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
    } else {
        a.to_lowercase().cmp(&b.to_lowercase())
    }
}

/// Zero-allocation ASCII case-insensitive substring check with Unicode fallback.
#[inline]
fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        let first = n[0];
        let limit = h.len() - n.len();
        for i in 0..=limit {
            if h[i].to_ascii_lowercase() == first && h[i..i + n.len()].eq_ignore_ascii_case(n) {
                return true;
            }
        }
        false
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

pub(super) fn sort_remote_entries(
    entries: &[SftpEntry],
    show_hidden: bool,
    filter_text: &str,
    col: SortColumn,
    asc: bool,
    folders_first: bool,
) -> Vec<SftpEntry> {
    let query = lowercase_sort_key(filter_text.trim());
    if col == SortColumn::Name {
        // Schwartzian transform over compact indices: O(N) lowercase + SIMD `str::cmp` without
        // moving full `SftpEntry` structs during O(N log N) comparisons.
        let mut keyed: Vec<(bool, String, usize)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
            .filter(|(_, e)| contains_ci(&e.name, &query))
            .map(|(idx, e)| (!e.is_dir, lowercase_sort_key(&e.name), idx))
            .collect();
        keyed.sort_unstable_by(|a, b| {
            if folders_first {
                let dir_ord = a.0.cmp(&b.0);
                if dir_ord != std::cmp::Ordering::Equal {
                    return dir_ord;
                }
            }
            let ord = a.1.cmp(&b.1);
            if asc { ord } else { ord.reverse() }
        });
        return keyed.into_iter().map(|(_, _, idx)| entries[idx].clone()).collect();
    }

    if col == SortColumn::Kind {
        // Precompute `(is_file, kind_label, lowercase_name, idx)` once in O(N) so large groups
        // sharing the same file kind tie-break with SIMD `str::cmp`.
        let mut keyed: Vec<(bool, &'static str, String, usize)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
            .filter(|(_, e)| contains_ci(&e.name, &query))
            .map(|(idx, e)| {
                (
                    !e.is_dir,
                    entry_kind_label(&e.name, e.is_dir, e.is_symlink),
                    lowercase_sort_key(&e.name),
                    idx,
                )
            })
            .collect();
        keyed.sort_unstable_by(|a, b| {
            if folders_first {
                let dir_ord = a.0.cmp(&b.0);
                if dir_ord != std::cmp::Ordering::Equal {
                    return dir_ord;
                }
            }
            let ord = a.1.cmp(b.1);
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| a.2.cmp(&b.2))
        });
        return keyed
            .into_iter()
            .map(|(_, _, _, idx)| entries[idx].clone())
            .collect();
    }

    let mut indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
        .filter(|(_, e)| contains_ci(&e.name, &query))
        .map(|(idx, _)| idx)
        .collect();
    indices.sort_unstable_by(|&ai, &bi| {
        let a = &entries[ai];
        let b = &entries[bi];
        if folders_first {
            let dir_ord = (!a.is_dir).cmp(&(!b.is_dir));
            if dir_ord != std::cmp::Ordering::Equal {
                return dir_ord;
            }
        }
        let ord = match col {
            SortColumn::Name => cmp_name_ci(&a.name, &b.name),
            SortColumn::Size => a.size.cmp(&b.size),
            SortColumn::Modified => a.mtime.unwrap_or(0).cmp(&b.mtime.unwrap_or(0)),
            SortColumn::Kind => entry_kind_label(&a.name, a.is_dir, a.is_symlink)
                .cmp(entry_kind_label(&b.name, b.is_dir, b.is_symlink)),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| cmp_name_ci(&a.name, &b.name))
    });
    indices.into_iter().map(|idx| entries[idx].clone()).collect()
}

pub(super) fn sort_local_entries(
    entries: &[LocalEntry],
    show_hidden: bool,
    filter_text: &str,
    col: SortColumn,
    asc: bool,
    folders_first: bool,
) -> Vec<LocalEntry> {
    let query = lowercase_sort_key(filter_text.trim());
    if col == SortColumn::Name {
        let mut keyed: Vec<(bool, String, usize)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
            .filter(|(_, e)| contains_ci(&e.name, &query))
            .map(|(idx, e)| (!e.is_dir, lowercase_sort_key(&e.name), idx))
            .collect();
        keyed.sort_unstable_by(|a, b| {
            if folders_first {
                let dir_ord = a.0.cmp(&b.0);
                if dir_ord != std::cmp::Ordering::Equal {
                    return dir_ord;
                }
            }
            let ord = a.1.cmp(&b.1);
            if asc { ord } else { ord.reverse() }
        });
        return keyed.into_iter().map(|(_, _, idx)| entries[idx].clone()).collect();
    }

    if col == SortColumn::Kind {
        // Precompute `(is_file, kind_label, lowercase_name, idx)` once in O(N) so large groups
        // sharing the same file kind tie-break with SIMD `str::cmp`.
        let mut keyed: Vec<(bool, &'static str, String, usize)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
            .filter(|(_, e)| contains_ci(&e.name, &query))
            .map(|(idx, e)| {
                (
                    !e.is_dir,
                    entry_kind_label(&e.name, e.is_dir, e.is_symlink),
                    lowercase_sort_key(&e.name),
                    idx,
                )
            })
            .collect();
        keyed.sort_unstable_by(|a, b| {
            if folders_first {
                let dir_ord = a.0.cmp(&b.0);
                if dir_ord != std::cmp::Ordering::Equal {
                    return dir_ord;
                }
            }
            let ord = a.1.cmp(b.1);
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| a.2.cmp(&b.2))
        });
        return keyed
            .into_iter()
            .map(|(_, _, _, idx)| entries[idx].clone())
            .collect();
    }

    let mut indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
        .filter(|(_, e)| contains_ci(&e.name, &query))
        .map(|(idx, _)| idx)
        .collect();
    indices.sort_unstable_by(|&ai, &bi| {
        let a = &entries[ai];
        let b = &entries[bi];
        if folders_first {
            let dir_ord = (!a.is_dir).cmp(&(!b.is_dir));
            if dir_ord != std::cmp::Ordering::Equal {
                return dir_ord;
            }
        }
        let ord = match col {
            SortColumn::Name => cmp_name_ci(&a.name, &b.name),
            SortColumn::Size => a.size.cmp(&b.size),
            SortColumn::Modified => a.mtime.unwrap_or(0).cmp(&b.mtime.unwrap_or(0)),
            SortColumn::Kind => entry_kind_label(&a.name, a.is_dir, a.is_symlink)
                .cmp(entry_kind_label(&b.name, b.is_dir, b.is_symlink)),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| cmp_name_ci(&a.name, &b.name))
    });
    indices.into_iter().map(|idx| entries[idx].clone()).collect()
}

/// Return a normalized `(start, end)` pair in visual top-to-bottom, left-to-right order,
/// or `None` if there is no non-empty selection.
pub(super) fn normalized_log_selection(
    sel: Option<(LogTextPos, LogTextPos)>,
) -> Option<(LogTextPos, LogTextPos)> {
    let (a, b) = sel?;
    match a.cmp_visual(&b) {
        std::cmp::Ordering::Equal => None,
        std::cmp::Ordering::Less => Some((a, b)),
        std::cmp::Ordering::Greater => Some((b, a)),
    }
}

/// Compute `(start_byte, end_byte, extends_to_next_line)` for a single Activity Log row.
pub(super) fn log_row_selection_range(
    sel: Option<(LogTextPos, LogTextPos)>,
    row_seq: u64,
    line_len: usize,
) -> Option<(usize, usize, bool)> {
    let (start, end) = normalized_log_selection(sel)?;
    // Visual order has highest `seq` at the top, so selected rows satisfy `end.seq <= row_seq <= start.seq`.
    if row_seq > start.seq || row_seq < end.seq {
        return None;
    }
    let s = if row_seq == start.seq {
        start.byte_idx.min(line_len)
    } else {
        0
    };
    let e = if row_seq == end.seq {
        end.byte_idx.min(line_len)
    } else {
        line_len
    };
    let extends_to_next = row_seq > end.seq;
    if s < e || extends_to_next {
        Some((s, e, extends_to_next))
    } else {
        None
    }
}

/// Extract the selected Activity Log text in visual top-to-bottom order.
pub(super) fn extract_selected_log_text(
    entries: &VecDeque<ActivityLogEntry>,
    sel: Option<(LogTextPos, LogTextPos)>,
) -> Option<String> {
    let (start, end) = normalized_log_selection(sel)?;
    let mut lines = Vec::new();
    for entry in entries.iter().rev() {
        if entry.seq > start.seq {
            continue;
        }
        if entry.seq < end.seq {
            break;
        }
        let full = entry.full_line();
        let len = full.len();
        let mut s = if entry.seq == start.seq {
            start.byte_idx.min(len)
        } else {
            0
        };
        let mut e = if entry.seq == end.seq {
            end.byte_idx.min(len)
        } else {
            len
        };
        while s > 0 && !full.is_char_boundary(s) {
            s -= 1;
        }
        while e < len && !full.is_char_boundary(e) {
            e += 1;
        }
        if s <= e {
            lines.push(full[s..e].to_string());
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// Find `(start_byte, end_byte)` of the word/token at `byte_idx` for double-click selection.
pub(super) fn log_word_bounds_at(s: &str, byte_idx: usize) -> (usize, usize) {
    if s.is_empty() {
        return (0, 0);
    }
    let mut cur = byte_idx.min(s.len());
    while cur > 0 && !s.is_char_boundary(cur) {
        cur -= 1;
    }
    let target_pos = if cur < s.len() {
        cur
    } else {
        s.char_indices().next_back().map_or(0, |(i, _)| i)
    };
    let classify = |c: char| -> u8 {
        if c.is_whitespace() {
            0
        } else if c.is_alphanumeric() || c == '_' {
            1
        } else {
            2
        }
    };
    let Some(ch) = s[target_pos..].chars().next() else {
        return (cur, cur);
    };
    let cls = classify(ch);
    let mut start = target_pos;
    for (i, c) in s[..target_pos].char_indices().rev() {
        if classify(c) == cls {
            start = i;
        } else {
            break;
        }
    }
    let scan = target_pos + ch.len_utf8();
    let mut end = scan;
    for (rel_i, c) in s[scan..].char_indices() {
        if classify(c) == cls {
            end = scan + rel_i + c.len_utf8();
        } else {
            break;
        }
    }
    (start, end)
}

pub(super) fn is_sftp_connection_error(err: &str) -> bool {
    err.starts_with("SFTP write failed")
        || err.starts_with("SFTP write timed out")
        || err.starts_with("SFTP read failed")
        || err.starts_with("SFTP read timed out")
        || err.starts_with("SFTP flush failed")
        || err.starts_with("SFTP flush timed out")
        || err.starts_with("SFTP body read failed")
        || err.starts_with("SFTP transport error")
        || err.starts_with("Mismatched SFTP")
        || err.starts_with("Unexpected SFTP")
        || err.starts_with("Invalid SFTP packet")
        || err.starts_with("Truncated SFTP")
        || err.starts_with("Timed out")
        || err.starts_with("Connection failed")
        || err.starts_with("Connection timed out")
        || err.starts_with("Authentication failed")
        || err.starts_with("Failed to start SFTP")
        || err.starts_with("Failed to open SSH")
        || err.contains("Broken pipe")
        || err.contains("Connection reset")
        || err.contains("unexpected end of file")
        || err.contains("channel closed")
}

/// Strictly parse an octal POSIX permission mode (`0`..=`07777`) entered by the user.
/// Rejects signs, whitespace inside the number, non-octal characters, and empty strings so
/// malformed input like `-644` or `.755` can never silently turn into `0000`.
pub(super) fn parse_octal_mode(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4
        || !trimmed.bytes().all(|b| matches!(b, b'0'..=b'7'))
    {
        return None;
    }
    u32::from_str_radix(trimmed, 8)
        .ok()
        .filter(|&m| m <= 0o7777)
}

/// Return `true` if renaming `old_path` to `new_path` would silently overwrite a distinct
/// existing filesystem entry. Allows case-only renames of the same file on case-insensitive
/// filesystems (e.g. macOS APFS / Windows NTFS).
pub(super) fn local_rename_would_clobber(old_path: &Path, new_path: &Path) -> bool {
    let Ok(new_meta) = std::fs::symlink_metadata(new_path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(old_meta) = std::fs::symlink_metadata(old_path)
            && old_meta.dev() == new_meta.dev()
            && old_meta.ino() == new_meta.ino()
        {
            return false;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = new_meta;
        if let (Some(old_name), Some(new_name)) = (
            old_path.file_name().and_then(|s| s.to_str()),
            new_path.file_name().and_then(|s| s.to_str()),
        ) && old_name.eq_ignore_ascii_case(new_name)
        {
            return false;
        }
    }
    true
}

/// Compute the next selection state for Up/Down arrow navigation (with optional Shift extension).
///
/// Returns `(selected_names, new_anchor, new_cursor, scroll_target_idx)`.
pub(super) fn compute_arrow_selection(
    names: &[&str],
    anchor: Option<&str>,
    cursor: Option<&str>,
    down: bool,
    extend: bool,
) -> Option<(HashSet<String>, String, String, usize)> {
    if names.is_empty() {
        return None;
    }
    let anchor_idx = anchor.and_then(|a| names.iter().position(|&n| n == a));
    let cur_idx = cursor
        .and_then(|c| names.iter().position(|&n| n == c))
        .or(anchor_idx);
    let next_idx = match cur_idx {
        None => 0,
        Some(i) if down => (i + 1).min(names.len() - 1),
        Some(i) => i.saturating_sub(1),
    };
    let next_name = names[next_idx].to_string();

    if extend {
        let fixed_anchor_idx = anchor_idx.or(cur_idx).unwrap_or(0);
        let (lo, hi) = if fixed_anchor_idx <= next_idx {
            (fixed_anchor_idx, next_idx)
        } else {
            (next_idx, fixed_anchor_idx)
        };
        let mut selected = HashSet::with_capacity(hi - lo + 1);
        for &n in &names[lo..=hi] {
            selected.insert(n.to_string());
        }
        let anchor_name = names[fixed_anchor_idx].to_string();
        Some((selected, anchor_name, next_name, next_idx))
    } else {
        let mut selected = HashSet::with_capacity(1);
        selected.insert(next_name.clone());
        Some((selected, next_name.clone(), next_name, next_idx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_counts_track_thousands_of_transitions_in_o1() {
        let mut counts = QueueCounts::default();
        for _ in 0..5_000 {
            counts.inc(&TransferStatus::Queued);
        }
        assert_eq!(counts.active(), 5_000);
        assert_eq!(counts.done(), 0);

        for i in 0..5_000 {
            counts.dec(&TransferStatus::Queued);
            counts.inc(&TransferStatus::Running);
            counts.dec(&TransferStatus::Running);
            match i % 10 {
                0 => counts.inc(&TransferStatus::Skipped),
                1 => counts.inc(&TransferStatus::Failed("err".to_string())),
                _ => counts.inc(&TransferStatus::Completed),
            }
        }
        assert_eq!(counts.active(), 0);
        assert_eq!(counts.failed, 500);
        assert_eq!(counts.skipped, 500);
        assert_eq!(counts.completed, 4_000);
        assert_eq!(counts.done(), 4_500);
    }

    #[test]
    fn batch_log_summary_coalesces_many_small_files() {
        let mut batch = BatchLogSummary::new();
        for _ in 0..2_500 {
            batch.record_transfer(TransferDirection::Upload, 1_024, 2);
        }
        for _ in 0..50 {
            batch.record_skip();
        }
        let mid = batch.format_progress_line().expect("progress summary");
        assert!(mid.contains("2500 uploaded"));
        assert!(mid.contains("50 skipped"));
        assert_eq!(batch.pending_events(), 0);

        for _ in 0..500 {
            batch.record_transfer(TransferDirection::Upload, 2_048, 2);
        }
        let final_line = batch.format_final_line().expect("final summary");
        assert!(final_line.contains("3000 uploaded"));
        assert!(final_line.contains("50 skipped"));
    }

    #[test]
    fn type_ahead_jumps_by_prefix_and_cycles_repeated_letters() {
        let names = [
            "Applications",
            "Coding",
            "Desktop",
            "Docker",
            "Documents",
            "Spärrlista till merinfo jan-27.csv",
            ".env",
        ];
        // Multi-char prefix jump
        assert_eq!(find_type_ahead_match(&names, "de", None), Some(2));
        assert_eq!(find_type_ahead_match(&names, "doc", None), Some(3));
        assert_eq!(find_type_ahead_match(&names, "docu", None), Some(4));
        // Unicode / Swedish characters
        assert_eq!(find_type_ahead_match(&names, "spä", None), Some(5));
        // Repeated single letter cycles Desktop -> Docker -> Documents -> Desktop
        assert_eq!(find_type_ahead_match(&names, "dd", Some(2)), Some(3));
        assert_eq!(find_type_ahead_match(&names, "ddd", Some(3)), Some(4));
        assert_eq!(find_type_ahead_match(&names, "dddd", Some(4)), Some(2));
        // Dotfile fallback when no regular name matches
        assert_eq!(find_type_ahead_match(&names, "env", None), Some(6));
    }

    #[test]
    fn classifies_common_file_icons() {
        assert_eq!(
            classify_file_icon("Spärrlista.csv"),
            FileIconKind::Spreadsheet
        );
        assert_eq!(classify_file_icon("Export.XLSX"), FileIconKind::Spreadsheet);
        assert_eq!(classify_file_icon(".env.production"), FileIconKind::Config);
        assert_eq!(classify_file_icon("deploy.sh"), FileIconKind::Shell);
        assert_eq!(classify_file_icon("backup.tar.gz"), FileIconKind::Archive);
        assert_eq!(classify_file_icon("main.rs"), FileIconKind::Code);
        assert_eq!(classify_file_icon("report.pdf"), FileIconKind::Pdf);
        assert_eq!(classify_file_icon("logo.png"), FileIconKind::Image);
        assert_eq!(classify_file_icon("README.md"), FileIconKind::Document);
        assert_eq!(classify_file_icon("mystery.bin"), FileIconKind::Generic);
    }

    #[test]
    fn builds_remote_and_local_breadcrumbs_anchored_at_home() {
        let (vis, anc) =
            build_remote_breadcrumbs("/home/forge/ifg-general-worker/storage", Some("/home/forge"));
        let vis_labels: Vec<&str> = vis.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(vis_labels, vec!["forge", "ifg-general-worker", "storage"]);
        assert_eq!(vis[0].1, "/home/forge");
        assert_eq!(vis[1].1, "/home/forge/ifg-general-worker");
        assert_eq!(anc.first().unwrap().0, "storage");
        assert_eq!(anc.last().unwrap().0, "/");

        let (outside_vis, _) = build_remote_breadcrumbs("/var/www/app", Some("/home/forge"));
        let outside_labels: Vec<&str> = outside_vis.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(outside_labels, vec!["/", "var", "www", "app"]);

        let home = PathBuf::from("/Users/alex");
        let p = PathBuf::from("/Users/alex/Repositories/fjord");
        let (lvis, lanc) = build_local_breadcrumbs(&p, Some(&home));
        let lvis_labels: Vec<&str> = lvis.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(lvis_labels, vec!["alex", "Repositories", "fjord"]);
        assert_eq!(lvis[0].1, home);
        assert_eq!(lanc.last().unwrap().0, "/");
    }

    #[test]
    fn activity_log_selection_extracts_single_and_multi_line_and_words() {
        let mut entries = VecDeque::new();
        entries.push_back(ActivityLogEntry {
            seq: 1,
            timestamp: "13:06:38".to_string(),
            level: LogLevel::Info,
            message: "Connecting SFTP session".to_string(),
        });
        entries.push_back(ActivityLogEntry {
            seq: 2,
            timestamp: "13:06:41".to_string(),
            level: LogLevel::Success,
            message: "Connected to host-01".to_string(),
        });
        entries.push_back(ActivityLogEntry {
            seq: 3,
            timestamp: "13:08:16".to_string(),
            level: LogLevel::Success,
            message: "DOWNLOAD Spärrlista.csv".to_string(),
        });

        // Visual order is newest first: seq 3 -> seq 2 -> seq 1.
        // Reverse drag from seq 1 up to seq 3 should still normalize top-to-bottom.
        let sel = Some((
            LogTextPos { seq: 1, byte_idx: 20 },
            LogTextPos { seq: 3, byte_idx: 10 },
        ));
        let extracted = extract_selected_log_text(&entries, sel).expect("selected text");
        assert_eq!(
            extracted,
            "DOWNLOAD Spärrlista.csv\n13:06:41  Connected to host-01\n13:06:38  Connecting"
        );

        // Single-line word selection (including Swedish UTF-8).
        let line = entries[2].full_line();
        let idx = line.find("Spärrlista").unwrap() + 3;
        let (ws, we) = log_word_bounds_at(&line, idx);
        assert_eq!(&line[ws..we], "Spärrlista");
    }

    #[test]
    fn formats_readable_and_iso_dates_and_sorts_mixed_vs_folders_first() {
        assert_eq!(
            format_sftp_calendar_parts(2026, 12, 21, 14, 1, "readable"),
            "21 Dec 2026 at 14:01"
        );
        assert_eq!(
            format_sftp_calendar_parts(2026, 12, 2, 8, 5, "readable"),
            "2 Dec 2026 at 08:05"
        );
        assert_eq!(
            format_sftp_calendar_parts(2026, 12, 21, 14, 1, "iso"),
            "2026-12-21 14:01"
        );

        let entries = vec![
            SftpEntry {
                name: "older-folder".to_string(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                permissions: 0o755,
                mtime: Some(100),
            },
            SftpEntry {
                name: "newest.csv".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 4096,
                permissions: 0o644,
                mtime: Some(300),
            },
            SftpEntry {
                name: "mid-folder".to_string(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                permissions: 0o755,
                mtime: Some(200),
            },
        ];

        // Mixed sorting by date descending puts newest file first, then mid-folder, then older-folder.
        let mixed = sort_remote_entries(&entries, true, "", SortColumn::Modified, false, false);
        let mixed_names: Vec<&str> = mixed.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(mixed_names, vec!["newest.csv", "mid-folder", "older-folder"]);

        // Folders-first keeps both folders above the file even when sorting by date descending.
        let grouped = sort_remote_entries(&entries, true, "", SortColumn::Modified, false, true);
        let grouped_names: Vec<&str> = grouped.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            grouped_names,
            vec!["mid-folder", "older-folder", "newest.csv"]
        );
    }

    #[test]
    fn formats_eta_and_collects_empty_directories_in_local_tree() {
        assert_eq!(format_eta_seconds(0), "~1s");
        assert_eq!(format_eta_seconds(45), "~45s");
        assert_eq!(format_eta_seconds(120), "~2m");
        assert_eq!(format_eta_seconds(125), "~2m 05s");
        assert_eq!(format_eta_seconds(3720), "~1h 02m");

        let root = std::env::temp_dir().join(format!("fjord-tree-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("empty-sub")).unwrap();
        std::fs::create_dir_all(root.join("nested/deep")).unwrap();
        std::fs::write(root.join("nested/file.txt"), b"hello").unwrap();

        let mut files = Vec::new();
        let cancel = AtomicBool::new(false);
        let (count, empty_dirs) = walk_local_tree_streaming(
            vec![(root.clone(), "project".to_string())],
            &cancel,
            |_dir, mut batch| {
                files.append(&mut batch);
                true
            },
        );

        assert_eq!(count, 1);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, vec!["project", "nested", "file.txt"]);
        assert!(empty_dirs.contains(&vec!["project".to_string(), "empty-sub".to_string()]));
        assert!(empty_dirs.contains(&vec!["project".to_string(), "nested".to_string(), "deep".to_string()]));
        assert!(!empty_dirs.contains(&vec!["project".to_string()]));

        // Cancellation stops discovery immediately before traversing subdirectories.
        let cancelled = AtomicBool::new(true);
        let (c_count, c_empty) = walk_local_tree_streaming(
            vec![(root.clone(), "project".to_string())],
            &cancelled,
            |_, _| true,
        );
        assert_eq!(c_count, 0);
        assert!(c_empty.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn distinguishes_sftp_connection_errors_from_filesystem_status_errors() {
        assert!(!is_sftp_connection_error("SFTP error (3): Permission denied"));
        assert!(!is_sftp_connection_error("SFTP error (2): No such file"));
        assert!(!is_sftp_connection_error("SFTP readdir error (3): Permission denied"));
        assert!(!is_sftp_connection_error("SFTP read error (3): Permission denied"));
        assert!(!is_sftp_connection_error("SFTP write error (4): Failure"));
        assert!(!is_sftp_connection_error("Permission denied"));

        assert!(is_sftp_connection_error("SFTP read failed: unexpected end of file"));
        assert!(is_sftp_connection_error("SFTP write timed out"));
        assert!(is_sftp_connection_error("Truncated SFTP packet"));
        assert!(is_sftp_connection_error("Connection failed: Connection refused"));
        assert!(is_sftp_connection_error("Authentication failed: invalid password"));
        assert!(is_sftp_connection_error("Failed to start SFTP subsystem: channel closed"));
    }

    #[test]
    fn parse_octal_mode_rejects_malformed_inputs_and_accepts_valid_modes() {
        assert_eq!(parse_octal_mode("0644"), Some(0o644));
        assert_eq!(parse_octal_mode("755"), Some(0o755));
        assert_eq!(parse_octal_mode("4755"), Some(0o4755));
        assert_eq!(parse_octal_mode("0000"), Some(0));
        assert_eq!(parse_octal_mode(" 0600 "), Some(0o600));

        // Previously `.trim_start_matches('0').max("0")` silently coerced inputs like "-644" or
        // ".755" into "0" (chmod 0000)! Ensure all malformed inputs are strictly rejected.
        assert_eq!(parse_octal_mode(""), None);
        assert_eq!(parse_octal_mode("   "), None);
        assert_eq!(parse_octal_mode("-644"), None);
        assert_eq!(parse_octal_mode("+755"), None);
        assert_eq!(parse_octal_mode(".755"), None);
        assert_eq!(parse_octal_mode("!invalid"), None);
        assert_eq!(parse_octal_mode("0888"), None);
        assert_eq!(parse_octal_mode("12345"), None);
        assert_eq!(parse_octal_mode("7 55"), None);
    }

    #[test]
    fn local_rename_would_clobber_detects_distinct_existing_targets() {
        let dir = std::env::temp_dir().join(format!("fjord-rename-check-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("draft.txt");
        let b = dir.join("config.yaml");
        let fresh = dir.join("renamed.txt");
        std::fs::write(&a, b"draft").unwrap();
        std::fs::write(&b, b"important").unwrap();

        assert!(local_rename_would_clobber(&a, &b));
        assert!(!local_rename_would_clobber(&a, &fresh));
        assert!(!local_rename_would_clobber(&a, &a));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shift_arrow_selection_extends_contracts_and_reverses_around_anchor() {
        let names = ["a", "b", "c", "d", "e"];

        // Plain Down from empty selects index 0.
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, None, None, true, false).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(anchor, "a");
        assert_eq!(cursor, "a");
        assert_eq!(sel, HashSet::from(["a".to_string()]));

        // Plain Down moves to "b".
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), true, false).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(anchor, "b");
        assert_eq!(cursor, "b");
        assert_eq!(sel, HashSet::from(["b".to_string()]));

        // Shift+Down twice selects b..=d while keeping anchor on "b".
        let (_, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), true, true).unwrap();
        assert_eq!(idx, 2);
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), true, true).unwrap();
        assert_eq!(idx, 3);
        assert_eq!(anchor, "b");
        assert_eq!(cursor, "d");
        assert_eq!(
            sel,
            HashSet::from(["b".to_string(), "c".to_string(), "d".to_string()])
        );

        // Shift+Up contracts back to b..=c.
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), false, true).unwrap();
        assert_eq!(idx, 2);
        assert_eq!(anchor, "b");
        assert_eq!(cursor, "c");
        assert_eq!(sel, HashSet::from(["b".to_string(), "c".to_string()]));

        // Shift+Up twice more crosses anchor "b" up to "a", selecting a..=b.
        let (_, anchor, cursor, _) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), false, true).unwrap();
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), false, true).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(anchor, "b");
        assert_eq!(cursor, "a");
        assert_eq!(sel, HashSet::from(["a".to_string(), "b".to_string()]));

        // Plain Down after range collapses to cursor+1 ("b") and resets anchor.
        let (sel, anchor, cursor, idx) =
            compute_arrow_selection(&names, Some(&anchor), Some(&cursor), true, false).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(anchor, "b");
        assert_eq!(cursor, "b");
        assert_eq!(sel, HashSet::from(["b".to_string()]));
    }

    #[test]
    fn push_history_capped_dedups_consecutive_and_evicts_oldest() {
        let mut stack: Vec<String> = Vec::new();
        push_history_capped(&mut stack, "/a".to_string());
        push_history_capped(&mut stack, "/a".to_string());
        assert_eq!(stack, vec!["/a"]);

        push_history_capped(&mut stack, "/b".to_string());
        push_history_capped(&mut stack, "/a".to_string());
        assert_eq!(stack, vec!["/a", "/b", "/a"]);

        let mut capped: Vec<usize> = Vec::new();
        for i in 0..(MAX_NAV_HISTORY + 10) {
            push_history_capped(&mut capped, i);
        }
        assert_eq!(capped.len(), MAX_NAV_HISTORY);
        assert_eq!(capped.first(), Some(&10));
        assert_eq!(capped.last(), Some(&(MAX_NAV_HISTORY + 9)));
    }

    #[test]
    fn format_transfer_stats_includes_average_speed() {
        assert_eq!(
            format_transfer_stats(2 * 1024 * 1024, 500),
            "2.0 MB in 0.5s · 4.0 MB/s"
        );
        assert_eq!(format_transfer_stats(0, 100), "0 B in 0.1s");
    }
}
