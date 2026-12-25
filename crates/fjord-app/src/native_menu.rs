//! Native macOS context menus (`NSMenu`), `Open With` application discovery (`NSWorkspace`),
//! and cross-platform OS file open / Quick Look helpers.
//!
//! On macOS, context menus are presented via AppKit's `NSMenu` scheduled cleanly onto GPUI's
//! foreground executor so AppKit's modal menu-tracking loop never re-enters GPUI's active `App`
//! borrow. On Windows/Linux, callers fall back to Fjord's GPUI popup menus.

use std::path::{Path, PathBuf};

use gpui::{App, Pixels, Point, Task, Window};

/// Declarative menu item for native OS popup menus.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
pub enum NativeMenuItem {
    Action {
        id: usize,
        title: String,
        enabled: bool,
        checked: bool,
        /// Optional local path (app bundle or directory/file) whose 16x16 OS icon is displayed.
        icon_path: Option<PathBuf>,
    },
    Submenu {
        title: String,
        items: Vec<NativeMenuItem>,
    },
    Separator,
}

impl NativeMenuItem {
    pub fn action(id: usize, title: impl Into<String>) -> Self {
        Self::Action {
            id,
            title: title.into(),
            enabled: true,
            checked: false,
            icon_path: None,
        }
    }

    pub fn action_enabled(id: usize, title: impl Into<String>, enabled: bool) -> Self {
        Self::Action {
            id,
            title: title.into(),
            enabled,
            checked: false,
            icon_path: None,
        }
    }

    pub fn action_checked(
        id: usize,
        title: impl Into<String>,
        checked: bool,
        icon_path: Option<PathBuf>,
    ) -> Self {
        Self::Action {
            id,
            title: title.into(),
            enabled: true,
            checked,
            icon_path,
        }
    }

    pub fn submenu(title: impl Into<String>, items: Vec<NativeMenuItem>) -> Self {
        Self::Submenu {
            title: title.into(),
            items,
        }
    }
}

/// Whether the current platform supports native OS context menus directly.
#[inline]
pub const fn is_supported() -> bool {
    cfg!(target_os = "macos")
}

/// Present a native OS context menu at `window_pos` (GPUI window coordinates, top-left origin).
///
/// Returns `Some(Task<Option<usize>>)` on macOS that resolves to the selected `NativeMenuItem::Action::id`
/// (or `None` if dismissed), or `None` on platforms that should render GPUI's fallback menu.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn popup_context_menu(
    window: &Window,
    window_pos: Point<Pixels>,
    is_dark: bool,
    items: Vec<NativeMenuItem>,
    cx: &App,
) -> Option<Task<Option<usize>>> {
    use std::cell::Cell;

    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, sel};
    use objc2_app_kit::{
        NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
        NSControlStateValueOff, NSControlStateValueOn, NSMenu, NSMenuItem, NSView, NSWorkspace,
    };
    use objc2_foundation::{NSObject, NSPoint, NSSize, NSString};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    if items.is_empty() {
        return None;
    }

    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return None;
    };

    // Retain the NSView so it remains alive until the foreground executor runs on the next tick.
    // SAFETY: `gpui_platform_macos` returns a live `NSView` pointer on the main AppKit thread.
    let view_ptr = appkit.ns_view.as_ptr().cast::<NSView>();
    let retained_view: Retained<NSView> = unsafe { Retained::retain(view_ptr)? };

    // Wrapper used only to move the retained NSView into GPUI's main-thread foreground executor.
    struct MainThreadView(Retained<NSView>);
    // SAFETY: `MainThreadView` is only ever dereferenced inside `foreground_executor` after
    // verifying `MainThreadMarker::new()`.
    unsafe impl Send for MainThreadView {}

    let main_view = MainThreadView(retained_view);
    let pos_x = f32::from(window_pos.x) as f64;
    let pos_y = f32::from(window_pos.y) as f64;

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "FjordNativeMenuTarget"]
        #[ivars = Cell<Option<isize>>]
        struct FjordNativeMenuTarget;

        impl FjordNativeMenuTarget {
            #[unsafe(method(menuItemSelected:))]
            fn menu_item_selected(&self, sender: &NSMenuItem) {
                self.ivars().set(Some(sender.tag()));
            }
        }
    );

    impl FjordNativeMenuTarget {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(Cell::new(None));
            // SAFETY: `NSObject::init` initializes the newly allocated object.
            unsafe { objc2::msg_send![super(this), init] }
        }
    }

    fn build_ns_menu(
        items: &[NativeMenuItem],
        target: &FjordNativeMenuTarget,
        workspace: &NSWorkspace,
        mtm: MainThreadMarker,
    ) -> Retained<NSMenu> {
        let menu = NSMenu::new(mtm);
        menu.setAutoenablesItems(false);
        let empty = NSString::from_str("");

        for entry in items {
            match entry {
                NativeMenuItem::Separator => {
                    let sep = NSMenuItem::separatorItem(mtm);
                    menu.addItem(&sep);
                }
                NativeMenuItem::Action {
                    id,
                    title,
                    enabled,
                    checked,
                    icon_path,
                } => {
                    let ns_title = NSString::from_str(title);
                    // SAFETY: valid selector `menuItemSelected:` on `FjordNativeMenuTarget`.
                    let item = unsafe {
                        NSMenuItem::initWithTitle_action_keyEquivalent(
                            mtm.alloc(),
                            &ns_title,
                            Some(sel!(menuItemSelected:)),
                            &empty,
                        )
                    };
                    item.setTag(*id as isize);
                    item.setEnabled(*enabled);
                    item.setState(if *checked {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                    // SAFETY: `target` stays alive for the full synchronous lifetime of `popUpMenu`.
                    unsafe {
                        let target_obj: &AnyObject =
                            &*(target as *const FjordNativeMenuTarget as *const AnyObject);
                        item.setTarget(Some(target_obj));
                    }
                    if let Some(path) = icon_path {
                        let ns_path = NSString::from_str(&path.to_string_lossy());
                        let icon = workspace.iconForFile(&ns_path);
                        icon.setSize(NSSize::new(16.0, 16.0));
                        item.setImage(Some(&icon));
                    }
                    menu.addItem(&item);
                }
                NativeMenuItem::Submenu { title, items: sub } => {
                    let ns_title = NSString::from_str(title);
                    let parent_item = unsafe {
                        NSMenuItem::initWithTitle_action_keyEquivalent(
                            mtm.alloc(),
                            &ns_title,
                            None,
                            &empty,
                        )
                    };
                    if sub.is_empty() {
                        parent_item.setEnabled(false);
                    } else {
                        let sub_menu = build_ns_menu(sub, target, workspace, mtm);
                        parent_item.setSubmenu(Some(&sub_menu));
                    }
                    menu.addItem(&parent_item);
                }
            }
        }
        menu
    }

    let task = cx.foreground_executor().spawn(async move {
        let mtm = MainThreadMarker::new()?;
        let ns_view = &main_view.0;
        // Abort cleanly if the window was closed before the menu popped up.
        ns_view.window()?;

        let target = FjordNativeMenuTarget::new(mtm);
        let workspace = NSWorkspace::sharedWorkspace();
        let menu = build_ns_menu(&items, &target, &workspace, mtm);

        // Match the active surface's light/dark appearance (e.g. Daylight SFTP vs Slate Terminal).
        // SAFETY: `NSAppearanceNameDarkAqua` / `NSAppearanceNameAqua` are static AppKit globals.
        let appearance_name = unsafe {
            if is_dark {
                NSAppearanceNameDarkAqua
            } else {
                NSAppearanceNameAqua
            }
        };
        if let Some(appearance) = NSAppearance::appearanceNamed(appearance_name) {
            menu.setAppearance(Some(&appearance));
        }

        let bounds = ns_view.bounds();
        let y = if ns_view.isFlipped() {
            pos_y
        } else {
            (bounds.size.height - pos_y).max(0.0)
        };
        let location = NSPoint::new(pos_x, y);

        let _ = menu.popUpMenuPositioningItem_atLocation_inView(None, location, Some(ns_view));
        target.ivars().get().and_then(|t| usize::try_from(t).ok())
    });

    Some(task)
}

#[cfg(not(target_os = "macos"))]
pub fn popup_context_menu(
    _window: &Window,
    _window_pos: Point<Pixels>,
    _is_dark: bool,
    _items: Vec<NativeMenuItem>,
    _cx: &App,
) -> Option<Task<Option<usize>>> {
    None
}

/// Discover installed macOS applications capable of opening a file (with the default app first).
///
/// For remote files that aren't downloaded yet, pass `local_path = None` and the remote `file_name`
/// so we probe macOS LaunchServices using an empty temp file with the same extension.
#[cfg(target_os = "macos")]
pub fn open_with_apps_for_file(local_path: Option<&Path>, file_name: &str) -> Vec<(String, PathBuf)> {
    use std::collections::HashSet;

    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSString, NSURL};

    let probe_path: PathBuf = match local_path {
        Some(p) if p.exists() => p.to_path_buf(),
        _ => {
            let ext = Path::new(file_name)
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| !e.is_empty() && e.len() <= 16 && e.chars().all(|c| c.is_ascii_alphanumeric()));
            let dir = match private_probe_temp_dir() {
                Ok(d) => d,
                Err(_) => return Vec::new(),
            };
            let probe = match ext {
                Some(e) => dir.join(format!("sample.{e}")),
                None => dir.join("sample.txt"),
            };
            if std::fs::symlink_metadata(&probe).is_err() {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let _ = opts.open(&probe);
            }
            probe
        }
    };

    let workspace = NSWorkspace::sharedWorkspace();
    let ns_path = NSString::from_str(&probe_path.to_string_lossy());
    let file_url = NSURL::fileURLWithPath(&ns_path);

    let default_app_path: Option<PathBuf> = workspace
        .URLForApplicationToOpenURL(&file_url)
        .and_then(|u| u.path())
        .map(|p| PathBuf::from(p.to_string()));

    let urls = workspace.URLsForApplicationsToOpenURL(&file_url);
    let mut apps: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for idx in 0..urls.count() {
        let url = urls.objectAtIndex(idx);
        let Some(p_ns) = url.path() else {
            continue;
        };
        let app_path = PathBuf::from(p_ns.to_string());
        if !seen.insert(app_path.clone()) {
            continue;
        }
        let raw_name = app_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Application")
            .to_string();
        apps.push((raw_name, app_path));
    }

    // Place the default application first (with "(default)" suffix), sort the rest alphabetically.
    apps.sort_by(|a, b| {
        let a_def = default_app_path.as_ref().is_some_and(|d| d == &a.1);
        let b_def = default_app_path.as_ref().is_some_and(|d| d == &b.1);
        b_def
            .cmp(&a_def)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    if let Some(def) = &default_app_path
        && let Some(first) = apps.first_mut()
        && &first.1 == def
    {
        first.0 = format!("{} (default)", first.0);
    }
    apps.truncate(16);
    apps
}

#[cfg(not(target_os = "macos"))]
pub fn open_with_apps_for_file(
    _local_path: Option<&Path>,
    _file_name: &str,
) -> Vec<(String, PathBuf)> {
    Vec::new()
}

/// Open a local file or directory with the OS default application (or a specific app bundle).
pub fn open_path_with_os(path: &Path, app: Option<&Path>) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    if !canonical.is_absolute() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("/usr/bin/open");
        if let Some(app_path) = app
            && app_path.is_absolute()
        {
            cmd.arg("-a").arg(app_path);
        }
        let _ = cmd.arg("--").arg(&canonical).spawn();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = app;
        let explorer = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("explorer.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
        let _ = std::process::Command::new(explorer)
            .arg(&canonical)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = app;
        let _ = std::process::Command::new("xdg-open").arg(&canonical).spawn();
    }
}

/// Open the OS "Open With…" picker dialog on Windows (on macOS, apps are listed inline in the submenu).
#[cfg(windows)]
pub fn open_with_dialog_windows(path: &Path) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    let rundll = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("rundll32.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\rundll32.exe"));
    let _ = std::process::Command::new(rundll)
        .arg("shell32.dll,OpenAs_RunDLL")
        .arg(canonical)
        .spawn();
}

/// Launch macOS Quick Look (`qlmanage -p`) for a local file.
#[cfg(target_os = "macos")]
pub fn quick_look_path(path: &Path) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    let _ = std::process::Command::new("/usr/bin/qlmanage")
        .arg("-p")
        .arg("--")
        .arg(canonical)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Returns `true` when `file_name` has an executable, script, or OS launcher extension that
/// should never be launched automatically from an untrusted remote SFTP server.
pub fn is_dangerous_remote_open_filename(file_name: &str) -> bool {
    let Some(ext) = Path::new(file_name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "app"
            | "bat"
            | "cmd"
            | "com"
            | "command"
            | "cpl"
            | "csh"
            | "desktop"
            | "dmg"
            | "exe"
            | "hta"
            | "inetloc"
            | "jar"
            | "jse"
            | "js"
            | "ksh"
            | "lnk"
            | "msi"
            | "msp"
            | "pkg"
            | "ps1"
            | "psm1"
            | "reg"
            | "scf"
            | "scpt"
            | "scr"
            | "sh"
            | "terminal"
            | "tool"
            | "url"
            | "vb"
            | "vbe"
            | "vbs"
            | "webloc"
            | "workflow"
            | "wsf"
            | "wsh"
            | "zsh"
    )
}

fn process_temp_nonce() -> &'static str {
    static NONCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NONCE.get_or_init(|| uuid::Uuid::new_v4().simple().to_string())
}

fn preview_temp_root_parent() -> PathBuf {
    dirs::cache_dir()
        .or_else(dirs::data_local_dir)
        .map(|base| base.join("Fjord").join("tmp"))
        .unwrap_or_else(std::env::temp_dir)
}

fn ensure_owned_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        // SAFETY: `geteuid()` is a thread-safe read-only POSIX syscall.
        #[allow(unsafe_code)]
        let expected_uid = unsafe { libc::geteuid() };
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("Refusing symlinked or non-directory temp preview path".to_string());
                }
                if meta.uid() != expected_uid {
                    return Err("Refusing temp preview directory owned by another user".to_string());
                }
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("Could not secure temp preview directory: {e}"))?;
                let verified = std::fs::symlink_metadata(dir)
                    .map_err(|e| format!("Could not verify temp preview directory: {e}"))?;
                if (verified.mode() & 0o077) != 0 {
                    return Err("Temp preview directory permissions are not private".to_string());
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|e| format!("Could not create temp preview folder: {e}"))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("Could not secure temp preview folder: {e}"))?;
                let verified = std::fs::symlink_metadata(dir)
                    .map_err(|e| format!("Could not verify temp preview folder: {e}"))?;
                if verified.file_type().is_symlink()
                    || !verified.file_type().is_dir()
                    || verified.uid() != expected_uid
                    || (verified.mode() & 0o077) != 0
                {
                    return Err("Temp preview directory failed ownership/permission check".to_string());
                }
                Ok(())
            }
            Err(err) => Err(format!("Could not inspect temp preview folder: {err}")),
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err("Refusing symlinked or non-directory temp preview path".to_string());
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Could not create temp preview folder: {e}"))
    }
}

#[cfg(target_os = "macos")]
fn private_probe_temp_dir() -> Result<PathBuf, String> {
    let parent = preview_temp_root_parent();
    ensure_owned_private_dir(&parent)?;
    let dir = parent.join(format!(
        "fjord-openwith-probe-{}-{}",
        std::process::id(),
        process_temp_nonce()
    ));
    ensure_owned_private_dir(&dir)?;
    Ok(dir)
}

/// Create a private per-user temporary preview directory (`0o700` on Unix, random nonce) for
/// opening or Quick Looking remote SFTP files without touching the local pane directory.
pub fn remote_preview_temp_dir() -> Result<PathBuf, String> {
    let parent = preview_temp_root_parent();
    ensure_owned_private_dir(&parent)?;
    let dir = parent.join(format!(
        "fjord-sftp-preview-{}-{}",
        std::process::id(),
        process_temp_nonce()
    ));
    ensure_owned_private_dir(&dir)?;
    Ok(dir)
}

/// Create a deterministic, isolated subdirectory inside `remote_preview_temp_dir()` scoped to a
/// specific `(host_key, remote_path)` pair so opening two remote files with the same basename
/// (e.g. `/site-a/.env` and `/site-b/.env`) never overwrites one with the other or triggers
/// cross-file auto-upload corruption.
pub fn remote_preview_temp_dir_for(scope_key: &str, remote_path: &str) -> Result<PathBuf, String> {
    let base = remote_preview_temp_dir()?;
    let bucket = remote_preview_scope_hash(scope_key, remote_path);
    let sub = base.join(bucket);
    ensure_owned_private_dir(&sub)?;
    Ok(sub)
}

fn remote_preview_scope_hash(scope_key: &str, remote_path: &str) -> String {
    // Two independent 64-bit FNV-1a passes with distinct seeds -> 128-bit hex bucket name.
    fn fnv1a(seed: u64, parts: &[&[u8]]) -> u64 {
        let mut h = seed;
        for part in parts {
            for &b in *part {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }
    let lo = fnv1a(0xcbf2_9ce4_8422_2325, &[scope_key.as_bytes(), remote_path.as_bytes()]);
    let hi = fnv1a(0x8422_2325_cbf2_9ce4, &[remote_path.as_bytes(), scope_key.as_bytes()]);
    format!("{hi:016x}{lo:016x}")
}

/// Remove stale `fjord-sftp-preview-<pid>` and `fjord-openwith-probe-<pid>` temporary directories
/// left behind by exited Fjord processes so sensitive remote file previews do not accumulate.
pub fn cleanup_stale_temp_dirs() {
    cleanup_stale_temp_dirs_in(&preview_temp_root_parent(), std::process::id());
    cleanup_stale_temp_dirs_in(&std::env::temp_dir(), std::process::id());
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn is_process_dead(pid: u32) -> bool {
    let Ok(pid_i32) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs a standard POSIX existence check without sending a signal.
    let rc = unsafe { libc::kill(pid_i32, 0) };
    if rc == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

fn cleanup_stale_temp_dirs_in(base_dir: &Path, current_pid: u32) {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let suffix = name_str
            .strip_prefix("fjord-sftp-preview-")
            .or_else(|| name_str.strip_prefix("fjord-openwith-probe-"));
        let Some(suffix) = suffix else {
            continue;
        };
        let pid_str = suffix.split('-').next().unwrap_or(suffix);
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == current_pid {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            #[allow(unsafe_code)]
            let my_uid = unsafe { libc::geteuid() };
            if meta.uid() != my_uid {
                continue;
            }
        }
        #[cfg(unix)]
        let should_remove = is_process_dead(pid);
        #[cfg(not(unix))]
        let should_remove = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= std::time::Duration::from_secs(15 * 60));
        let _ = &now;
        if should_remove {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Convert a Unix epoch timestamp (seconds) into local calendar components:
/// `(year, month 1..=12, day 1..=31, hour 0..=23, minute 0..=59)`.
///
/// Uses the OS timezone database (`localtime_r` on Unix, `_localtime64_s` on Windows) so
/// historical daylight-saving offsets match Finder and File Explorer, falling back to UTC
/// if the timestamp falls outside the OS range.
#[allow(unsafe_code)]
pub fn local_calendar_parts(secs: u64) -> (i64, u32, u32, u32, u32) {
    #[cfg(unix)]
    {
        if let Ok(t) = libc::time_t::try_from(secs) {
            let mut tm: libc::tm = unsafe { std::mem::zeroed() };
            // SAFETY: `t` and `tm` are valid stack locals; `localtime_r` is thread-safe.
            let res = unsafe { libc::localtime_r(&t, &mut tm) };
            if !res.is_null() {
                return (
                    i64::from(tm.tm_year) + 1900,
                    (tm.tm_mon + 1).clamp(1, 12) as u32,
                    tm.tm_mday.clamp(1, 31) as u32,
                    tm.tm_hour.clamp(0, 23) as u32,
                    tm.tm_min.clamp(0, 59) as u32,
                );
            }
        }
    }

    #[cfg(windows)]
    {
        #[repr(C)]
        struct WinTm {
            tm_sec: i32,
            tm_min: i32,
            tm_hour: i32,
            tm_mday: i32,
            tm_mon: i32,
            tm_year: i32,
            tm_wday: i32,
            tm_yday: i32,
            tm_isdst: i32,
        }
        unsafe extern "C" {
            fn _localtime64_s(tm: *mut WinTm, timer: *const i64) -> i32;
        }
        if let Ok(t) = i64::try_from(secs) {
            let mut tm = WinTm {
                tm_sec: 0,
                tm_min: 0,
                tm_hour: 0,
                tm_mday: 0,
                tm_mon: 0,
                tm_year: 0,
                tm_wday: 0,
                tm_yday: 0,
                tm_isdst: 0,
            };
            // SAFETY: `tm` and `t` are valid stack locals passed to UCRT `_localtime64_s`.
            if unsafe { _localtime64_s(&mut tm, &t) } == 0 {
                return (
                    i64::from(tm.tm_year) + 1900,
                    (tm.tm_mon + 1).clamp(1, 12) as u32,
                    tm.tm_mday.clamp(1, 31) as u32,
                    tm.tm_hour.clamp(0, 23) as u32,
                    tm.tm_min.clamp(0, 59) as u32,
                );
            }
        }
    }

    utc_calendar_parts(secs)
}

/// Pure UTC fallback calendar decomposition (Howard Hinnant's civil-from-days algorithm).
pub fn utc_calendar_parts(secs: u64) -> (i64, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hour, minute)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_stale_temp_dirs_sweeps_dead_pids_and_keeps_active_and_unrelated() {
        let root = std::env::temp_dir().join(format!(
            "fjord-temp-sweep-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let current_pid = std::process::id();
        let own_preview = root.join(format!("fjord-sftp-preview-{current_pid}"));
        let unrelated = root.join("other-app-temp");
        std::fs::create_dir_all(&own_preview).unwrap();
        std::fs::create_dir_all(&unrelated).unwrap();

        #[cfg(unix)]
        {
            // Spawn and reap a short-lived child process so we have a guaranteed-dead PID.
            let mut child = std::process::Command::new("/usr/bin/true")
                .spawn()
                .expect("spawn /usr/bin/true");
            let dead_pid = child.id();
            let _ = child.wait();

            let dead_preview = root.join(format!("fjord-sftp-preview-{dead_pid}"));
            let dead_probe = root.join(format!("fjord-openwith-probe-{dead_pid}"));
            std::fs::create_dir_all(&dead_preview).unwrap();
            std::fs::create_dir_all(&dead_probe).unwrap();
            std::fs::write(dead_preview.join("secret.env"), b"KEY=1").unwrap();

            cleanup_stale_temp_dirs_in(&root, current_pid);
            assert!(!dead_preview.exists());
            assert!(!dead_probe.exists());
        }

        #[cfg(not(unix))]
        {
            cleanup_stale_temp_dirs_in(&root, current_pid);
        }

        assert!(own_preview.exists());
        assert!(unrelated.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remote_preview_temp_dir_for_isolates_same_basename_across_paths_and_hosts() {
        let dir_a = remote_preview_temp_dir_for("user@host-a:22", "/var/www/site-a/.env")
            .expect("site-a dir");
        let dir_b = remote_preview_temp_dir_for("user@host-a:22", "/var/www/site-b/.env")
            .expect("site-b dir");
        let dir_other_host =
            remote_preview_temp_dir_for("user@host-b:22", "/var/www/site-a/.env")
                .expect("host-b dir");
        let dir_a_again = remote_preview_temp_dir_for("user@host-a:22", "/var/www/site-a/.env")
            .expect("site-a dir again");

        assert_eq!(dir_a, dir_a_again);
        assert_ne!(dir_a, dir_b);
        assert_ne!(dir_a, dir_other_host);
        assert_ne!(dir_b, dir_other_host);
        assert!(dir_a.is_dir());
        assert!(dir_b.is_dir());
        assert!(dir_other_host.is_dir());

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_other_host);
    }
}
