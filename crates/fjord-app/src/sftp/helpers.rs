//! Pure SFTP view helpers: breadcrumbs, file-type icons, sorting, type-ahead matching, date formatting, and log text selection.

use super::*;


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
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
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

pub(super) fn collect_local_tree(
    dir: &Path,
    rel_prefix: &[String],
    depth: usize,
    out_files: &mut Vec<(PathBuf, Vec<String>, u64, Option<u64>)>,
    out_dirs: &mut Vec<Vec<String>>,
) {
    if depth > MAX_LOCAL_WALK_DEPTH || out_files.len() >= MAX_LOCAL_WALK_ENTRIES {
        return;
    }
    if out_dirs.len() < MAX_LOCAL_WALK_ENTRIES {
        out_dirs.push(rel_prefix.to_vec());
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out_files.len() >= MAX_LOCAL_WALK_ENTRIES {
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
        let mut rel = rel_prefix.to_vec();
        rel.push(safe);
        if lmeta.is_dir() {
            collect_local_tree(&path, &rel, depth + 1, out_files, out_dirs);
        } else if lmeta.is_file() {
            let mtime = lmeta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            out_files.push((path, rel, lmeta.len(), mtime));
        }
    }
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

pub(super) fn classify_file_icon(name: &str) -> FileIconKind {
    let lower = name.to_ascii_lowercase();
    if lower == ".env"
        || lower.starts_with(".env.")
        || matches!(
            lower.as_str(),
            ".gitignore" | ".gitattributes" | ".htaccess" | ".bashrc" | ".zshrc" | ".profile"
                | ".npmrc" | ".editorconfig" | "dockerfile" | "makefile"
        )
    {
        return FileIconKind::Config;
    }
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "csv" | "tsv" | "xlsx" | "xls" | "ods" | "numbers" => FileIconKind::Spreadsheet,
        "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "php" | "py" | "go" | "rb"
        | "java" | "c" | "cpp" | "cc" | "h" | "hpp" | "swift" | "kt" | "vue" | "svelte"
        | "html" | "htm" | "css" | "scss" | "sass" | "less" | "sql" | "graphql" => {
            FileIconKind::Code
        }
        "json" | "toml" | "yaml" | "yml" | "xml" | "ini" | "conf" | "cfg" | "env" | "lock"
        | "properties" | "plist" => FileIconKind::Config,
        "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" => FileIconKind::Shell,
        "pdf" => FileIconKind::Pdf,
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "dmg" | "pkg" | "deb"
        | "rpm" | "iso" => FileIconKind::Archive,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "bmp" | "heic" | "avif"
        | "tif" | "tiff" => FileIconKind::Image,
        "md" | "markdown" | "txt" | "log" | "rtf" | "doc" | "docx" => FileIconKind::Document,
        _ => FileIconKind::Generic,
    }
}

/// Crisp 16x15 single-element GPU-painted folder and file-type icons for SFTP file lists.
///
/// Using a single `canvas` element instead of 10-14 nested flexbox `div`s eliminates hundreds
/// of Taffy layout nodes per scroll frame while keeping identical razor-sharp geometry.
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
    render_entry_icon_kind(kind, is_dir, is_symlink, is_dark, on_accent_bg)
}

pub(super) fn render_entry_icon_kind(
    kind: FileIconKind,
    is_dir: bool,
    is_symlink: bool,
    is_dark: bool,
    on_accent_bg: bool,
) -> AnyElement {
    canvas(
        |_bounds, _window, _cx| {},
        move |bounds, _, window, _cx| {
            let x0 = bounds.origin.x;
            let y0 = bounds.origin.y;
            let paint_rect =
                |window: &mut Window, x: f32, y: f32, w: f32, h: f32, r: f32, bg: Hsla| {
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
        },
    )
    .flex_none()
    .w(px(16.0))
    .h(px(15.0))
    .into_any_element()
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

pub(super) fn find_type_ahead_match(names: &[&str], query: &str, current_idx: Option<usize>) -> Option<usize> {
    if names.is_empty() || query.is_empty() {
        return None;
    }

    // Standard case-insensitive prefix search (e.g. "de" -> "Desktop", "spä" -> "Spärrlista...").
    if let Some(idx) = names
        .iter()
        .position(|name| name.to_lowercase().starts_with(query))
    {
        return Some(idx);
    }

    // Repeated identical character (e.g. "d", "dd", "ddd") cycles through entries starting with it
    // when no entry literally begins with the repeated prefix.
    let mut chars = query.chars();
    if let Some(first) = chars.next()
        && query.chars().count() > 1
        && chars.all(|c| c == first)
    {
        let prefix = first.to_string();
        let start = current_idx.map_or(0, |i| (i + 1) % names.len());
        for offset in 0..names.len() {
            let idx = (start + offset) % names.len();
            if names[idx].to_lowercase().starts_with(&prefix) {
                return Some(idx);
            }
        }
    }

    // Convenience fallback: allow jumping to hidden dotfiles (e.g. "env" -> ".env") when no
    // regular entry matched from index 0.
    if !query.starts_with('.') {
        return names.iter().position(|name| {
            name.strip_prefix('.')
                .is_some_and(|rest| rest.to_lowercase().starts_with(query))
        });
    }

    None
}

pub(super) fn reveal_in_os_file_manager(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = path.parent().unwrap_or(path);
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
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
    if is_symlink {
        return if is_dir { "Folder Alias" } else { "Alias" };
    }
    if is_dir {
        return "Folder";
    }
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "csv" | "tsv" => "CSV File",
        "xlsx" | "xls" | "ods" | "numbers" => "Spreadsheet",
        _ => match classify_file_icon(name) {
            FileIconKind::Spreadsheet => "Spreadsheet",
            FileIconKind::Code => "Source Code",
            FileIconKind::Config => "Configuration",
            FileIconKind::Shell => "Shell Script",
            FileIconKind::Pdf => "PDF Document",
            FileIconKind::Archive => "Archive",
            FileIconKind::Image => "Image",
            FileIconKind::Document => "Document",
            FileIconKind::Generic => "File",
        },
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
    let query = filter_text.trim().to_ascii_lowercase();
    let mut keyed: Vec<(bool, String, &'static str, SftpEntry)> = entries
        .iter()
        .filter(|e| show_hidden || !e.name.starts_with('.'))
        .filter(|e| query.is_empty() || e.name.to_ascii_lowercase().contains(&query))
        .map(|e| {
            (
                !e.is_dir,
                e.name.to_lowercase(),
                entry_kind_label(&e.name, e.is_dir, e.is_symlink),
                e.clone(),
            )
        })
        .collect();
    keyed.sort_by(|a, b| {
        if folders_first {
            let dir_ord = a.0.cmp(&b.0);
            if dir_ord != std::cmp::Ordering::Equal {
                return dir_ord;
            }
        }
        let ord = match col {
            SortColumn::Name => a.1.cmp(&b.1),
            SortColumn::Size => a.3.size.cmp(&b.3.size),
            SortColumn::Modified => a.3.mtime.unwrap_or(0).cmp(&b.3.mtime.unwrap_or(0)),
            SortColumn::Kind => a.2.cmp(b.2),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| a.1.cmp(&b.1))
    });
    keyed.into_iter().map(|(_, _, _, e)| e).collect()
}

pub(super) fn sort_local_entries(
    entries: &[LocalEntry],
    show_hidden: bool,
    filter_text: &str,
    col: SortColumn,
    asc: bool,
    folders_first: bool,
) -> Vec<LocalEntry> {
    let query = filter_text.trim().to_ascii_lowercase();
    let mut keyed: Vec<(bool, String, &'static str, LocalEntry)> = entries
        .iter()
        .filter(|e| show_hidden || !e.name.starts_with('.'))
        .filter(|e| query.is_empty() || e.name.to_ascii_lowercase().contains(&query))
        .map(|e| {
            (
                !e.is_dir,
                e.name.to_lowercase(),
                entry_kind_label(&e.name, e.is_dir, e.is_symlink),
                e.clone(),
            )
        })
        .collect();
    keyed.sort_by(|a, b| {
        if folders_first {
            let dir_ord = a.0.cmp(&b.0);
            if dir_ord != std::cmp::Ordering::Equal {
                return dir_ord;
            }
        }
        let ord = match col {
            SortColumn::Name => a.1.cmp(&b.1),
            SortColumn::Size => a.3.size.cmp(&b.3.size),
            SortColumn::Modified => a.3.mtime.unwrap_or(0).cmp(&b.3.mtime.unwrap_or(0)),
            SortColumn::Kind => a.2.cmp(b.2),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| a.1.cmp(&b.1))
    });
    keyed.into_iter().map(|(_, _, _, e)| e).collect()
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

/// Elastic rubber-band overscroll state for SFTP file lists (top/bottom bounce).
#[derive(Debug, Default)]
pub(super) struct OverscrollBounce {
    pub(super) raw: f32,
    pub(super) visual: f32,
    pub(super) velocity: f32,
    pub(super) finger_down: bool,
    pub(super) last_input: Option<Instant>,
}

impl OverscrollBounce {
    const MAX_STRETCH: f32 = 52.0;
    const RUBBER_DAMPING: f32 = 0.55;
    const RUBBER_DIMENSION: f32 = 110.0;
    const SPRING_STIFFNESS: f32 = 280.0;
    const SPRING_DAMPING: f32 = 33.5;

    pub(super) fn rubber_band(raw: f32) -> f32 {
        let abs = raw.abs();
        if abs < f32::EPSILON {
            return 0.0;
        }
        let stretched = ((abs * Self::RUBBER_DAMPING * Self::RUBBER_DIMENSION)
            / (Self::RUBBER_DIMENSION + Self::RUBBER_DAMPING * abs))
            .min(Self::MAX_STRETCH);
        raw.signum() * stretched
    }

    pub(super) fn reset(&mut self) {
        self.raw = 0.0;
        self.visual = 0.0;
        self.velocity = 0.0;
        self.finger_down = false;
        self.last_input = None;
    }

    pub(super) fn is_active(&self) -> bool {
        self.visual.abs() >= 0.25 || self.velocity.abs() >= 2.0
    }

    /// Feed vertical edge overscroll (`> 0` past top, `< 0` past bottom).
    pub(super) fn push_edge_excess(&mut self, excess: f32, now: Instant) {
        self.last_input = Some(now);
        if self.finger_down {
            self.raw = (self.raw + excess).clamp(-420.0, 420.0);
            self.visual = Self::rubber_band(self.raw);
            self.velocity = 0.0;
        } else {
            // Inertial momentum flick or discrete scroll wheel: give a crisp elastic impulse
            // that visibly stretches past the edge and immediately rebounds via the spring.
            let dampened = (excess * 0.35).clamp(-22.0, 22.0);
            self.velocity = (self.velocity + dampened * 18.0).clamp(-620.0, 620.0);
            self.visual = (self.visual + dampened * 0.45).clamp(-Self::MAX_STRETCH, Self::MAX_STRETCH);
            self.raw = self.visual;
        }
    }

    /// Unwind active overscroll when the user reverses scroll direction before leaving the edge.
    /// Returns any leftover delta that should resume normal scrolling.
    pub(super) fn unwind(&mut self, delta: f32, now: Instant) -> f32 {
        self.last_input = Some(now);
        if self.raw > 0.0 && delta < 0.0 {
            let next = self.raw + delta;
            if next > 0.0 {
                self.raw = next;
                self.visual = Self::rubber_band(self.raw);
                self.velocity = 0.0;
                0.0
            } else {
                self.raw = 0.0;
                self.visual = 0.0;
                self.velocity = 0.0;
                next
            }
        } else if self.raw < 0.0 && delta > 0.0 {
            let next = self.raw + delta;
            if next < 0.0 {
                self.raw = next;
                self.visual = Self::rubber_band(self.raw);
                self.velocity = 0.0;
                0.0
            } else {
                self.raw = 0.0;
                self.visual = 0.0;
                self.velocity = 0.0;
                next
            }
        } else {
            delta
        }
    }

    /// Advance the critically-damped return spring by `dt_secs`. Returns `true` if still animating.
    pub(super) fn tick(&mut self, dt_secs: f32, now: Instant) -> bool {
        if self.finger_down {
            if self
                .last_input
                .is_some_and(|t| now.saturating_duration_since(t) > Duration::from_millis(1200))
            {
                self.finger_down = false;
            } else {
                return false;
            }
        }
        if !self.is_active() {
            self.raw = 0.0;
            self.visual = 0.0;
            self.velocity = 0.0;
            return false;
        }
        let dt = dt_secs.clamp(0.001, 0.032);
        let accel = -Self::SPRING_STIFFNESS * self.visual - Self::SPRING_DAMPING * self.velocity;
        self.velocity += accel * dt;
        self.visual = (self.visual + self.velocity * dt).clamp(-Self::MAX_STRETCH, Self::MAX_STRETCH);
        self.raw = self.visual;
        if !self.is_active() {
            self.raw = 0.0;
            self.visual = 0.0;
            self.velocity = 0.0;
            return false;
        }
        true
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
        let mut dirs = Vec::new();
        collect_local_tree(&root, &["project".to_string()], 0, &mut files, &mut dirs);

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, vec!["project", "nested", "file.txt"]);
        assert!(dirs.contains(&vec!["project".to_string()]));
        assert!(dirs.contains(&vec!["project".to_string(), "empty-sub".to_string()]));
        assert!(dirs.contains(&vec!["project".to_string(), "nested".to_string(), "deep".to_string()]));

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
    fn overscroll_bounce_stretches_asymptotically_and_springs_back_to_zero() {
        let now = Instant::now();
        let mut bounce = OverscrollBounce {
            finger_down: true,
            ..Default::default()
        };
        bounce.push_edge_excess(40.0, now);
        assert!(bounce.visual > 10.0 && bounce.visual < 40.0);

        // Pulling even further stays strictly bounded by MAX_STRETCH.
        bounce.push_edge_excess(500.0, now);
        assert!(bounce.visual <= OverscrollBounce::MAX_STRETCH);

        // Lifting fingers triggers critically-damped spring return back to 0.
        bounce.finger_down = false;
        let mut ticks = 0;
        while bounce.tick(0.016, now) && ticks < 200 {
            ticks += 1;
        }
        assert!(ticks > 5 && ticks < 120);
        assert_eq!(bounce.visual, 0.0);
        assert_eq!(bounce.velocity, 0.0);

        // Momentum flick (finger_down = false) produces a visible impulse and returns to 0.
        bounce.push_edge_excess(-30.0, now);
        assert!(bounce.visual < 0.0);
        let mut ticks2 = 0;
        while bounce.tick(0.016, now) && ticks2 < 200 {
            ticks2 += 1;
        }
        assert_eq!(bounce.visual, 0.0);
    }
}
