//! Native macOS context menus (`NSMenu`), `Open With` application discovery (`NSWorkspace`),
//! and cross-platform OS file open / Quick Look helpers.
//!
//! On macOS, context menus are presented via AppKit's `NSMenu` scheduled cleanly onto GPUI's
//! foreground executor so AppKit's modal menu-tracking loop never re-enters GPUI's active `App`
//! borrow. On Windows/Linux, callers fall back to Fjord's GPUI popup menus.

use std::path::{Path, PathBuf};

use gpui::{App, Pixels, Point, Task, Window};

/// Declarative menu item for native OS popup menus.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
#[derive(Debug, Clone)]
pub enum NativeMenuItem {
    Action {
        id: usize,
        title: String,
        enabled: bool,
        checked: bool,
        /// Optional local path (app bundle or directory/file) whose 16x16 OS icon is displayed.
        #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
    cfg!(any(target_os = "macos", target_os = "windows"))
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

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn popup_context_menu(
    window: &Window,
    window_pos: Point<Pixels>,
    is_dark: bool,
    items: Vec<NativeMenuItem>,
    cx: &App,
) -> Option<Task<Option<usize>>> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::{HWND, POINT};
    use windows::Win32::Graphics::Gdi::ClientToScreen;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, HMENU, MF_CHECKED, MF_GRAYED, MF_POPUP,
        MF_SEPARATOR, MF_STRING, SetForegroundWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
        TrackPopupMenuEx,
    };
    use windows::core::{PCSTR, PCWSTR, w};

    if items.is_empty() {
        return None;
    }

    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return None;
    };
    let hwnd_raw = win32.hwnd.get() as usize;
    let scale = window.scale_factor().max(0.5);
    let client_x = (f32::from(window_pos.x) * scale).round() as i32;
    let client_y = (f32::from(window_pos.y) * scale).round() as i32;

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        let mut wide: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
        wide.push(0);
        wide
    }

    // Apply undocumented Windows 10 1903+ dark mode preference for native Win32 menus
    // (`uxtheme.dll` ordinal 135 `SetPreferredAppMode` + ordinal 136 `FlushMenuThemes`).
    fn sync_win32_menu_theme(is_dark: bool) {
        unsafe {
            if let Ok(hmod) = GetModuleHandleW(w!("uxtheme.dll")) {
                let set_mode_ptr = GetProcAddress(hmod, PCSTR(135usize as *const u8));
                let flush_ptr = GetProcAddress(hmod, PCSTR(136usize as *const u8));
                if let Some(f) = set_mode_ptr {
                    let set_preferred_app_mode = std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        unsafe extern "system" fn(i32) -> i32,
                    >(f);
                    // 2 = ForceDark, 3 = ForceLight
                    let _ = set_preferred_app_mode(if is_dark { 2 } else { 3 });
                }
                if let Some(f) = flush_ptr {
                    let flush_menu_themes = std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        unsafe extern "system" fn(),
                    >(f);
                    flush_menu_themes();
                }
            }
        }
    }

    fn build_hmenu(items: &[NativeMenuItem]) -> windows::core::Result<HMENU> {
        unsafe {
            let menu = CreatePopupMenu()?;
            for entry in items {
                match entry {
                    NativeMenuItem::Separator => {
                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                    }
                    NativeMenuItem::Action {
                        id,
                        title,
                        enabled,
                        checked,
                        ..
                    } => {
                        let mut flags = MF_STRING;
                        if !*enabled {
                            flags |= MF_GRAYED;
                        }
                        if *checked {
                            flags |= MF_CHECKED;
                        }
                        let wide = encode_wide_nul(title);
                        // Win32 `TrackPopupMenuEx` returns 0 on dismiss, so encode IDs as 1-based.
                        let cmd_id = id.saturating_add(1);
                        let _ = AppendMenuW(menu, flags, cmd_id, PCWSTR(wide.as_ptr()));
                    }
                    NativeMenuItem::Submenu { title, items: sub } => {
                        let wide = encode_wide_nul(title);
                        if sub.is_empty() {
                            let _ = AppendMenuW(
                                menu,
                                MF_STRING | MF_GRAYED,
                                0,
                                PCWSTR(wide.as_ptr()),
                            );
                        } else if let Ok(sub_menu) = build_hmenu(sub) {
                            let _ = AppendMenuW(
                                menu,
                                MF_POPUP,
                                sub_menu.0 as usize,
                                PCWSTR(wide.as_ptr()),
                            );
                        }
                    }
                }
            }
            Ok(menu)
        }
    }

    let task = cx.foreground_executor().spawn(async move {
        sync_win32_menu_theme(is_dark);
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let Ok(hmenu) = build_hmenu(&items) else {
            return None;
        };
        unsafe {
            let mut pt = POINT {
                x: client_x,
                y: client_y,
            };
            let _ = ClientToScreen(hwnd, &mut pt);
            let _ = SetForegroundWindow(hwnd);
            let flags = (TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY).0;
            let chosen = TrackPopupMenuEx(hmenu, flags, pt.x, pt.y, hwnd, None).0;
            let _ = DestroyMenu(hmenu);
            if chosen > 0 {
                Some((chosen as usize).saturating_sub(1))
            } else {
                None
            }
        }
    });

    Some(task)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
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

/// Toggle macOS native Quick Look (`QLPreviewPanel`) for a local file.
///
/// If the panel is already visible and showing the same file, pressing Space / invoking Quick Look
/// again dismisses it cleanly (matching Finder). Falls back to `qlmanage -p` only if the system
/// `QuickLookUI` framework class is unavailable.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn quick_look_path(path: &Path) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    if quick_look_panel_show_or_toggle(&canonical, true) {
        return;
    }
    let _ = std::process::Command::new("/usr/bin/qlmanage")
        .arg("-p")
        .arg("--")
        .arg(canonical)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// If the macOS native `QLPreviewPanel` is currently visible, update it in place to preview `path`
/// so arrowing through files in SFTP follows the selection live.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn update_quick_look_if_visible(path: &Path) {
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return;
    };
    let _ = quick_look_panel_show_or_toggle(&canonical, false);
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn update_quick_look_if_visible(_path: &Path) {}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn quick_look_panel_show_or_toggle(canonical: &Path, open_if_hidden: bool) -> bool {
    use std::cell::RefCell;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
    use objc2_foundation::{NSObject, NSObjectProtocol, NSString, NSURL};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let Some(ql_cls) = AnyClass::get(c"QLPreviewPanel") else {
        return false;
    };

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "FjordQuickLookDataSource"]
        #[ivars = RefCell<Option<Retained<NSURL>>>]
        struct FjordQuickLookDataSource;

        unsafe impl NSObjectProtocol for FjordQuickLookDataSource {}

        impl FjordQuickLookDataSource {
            #[unsafe(method(numberOfPreviewItemsInPreviewPanel:))]
            fn number_of_preview_items(&self, _panel: *mut AnyObject) -> isize {
                if self.ivars().borrow().is_some() { 1 } else { 0 }
            }

            #[unsafe(method(previewPanel:previewItemAtIndex:))]
            fn preview_item_at_index(
                &self,
                _panel: *mut AnyObject,
                index: isize,
            ) -> *mut AnyObject {
                if index != 0 {
                    return std::ptr::null_mut();
                }
                match self.ivars().borrow().as_ref() {
                    Some(url) => Retained::as_ptr(url) as *mut AnyObject,
                    None => std::ptr::null_mut(),
                }
            }
        }
    );

    impl FjordQuickLookDataSource {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(RefCell::new(None));
            // SAFETY: `NSObject::init` initializes the newly allocated object.
            unsafe { msg_send![super(this), init] }
        }
    }

    thread_local! {
        static QL_STATE: RefCell<Option<(Retained<FjordQuickLookDataSource>, PathBuf)>> =
            const { RefCell::new(None) };
    }

    unsafe {
        let exists: Bool = msg_send![ql_cls, sharedPreviewPanelExists];
        if !open_if_hidden && !exists.as_bool() {
            return true;
        }
        let panel: *mut AnyObject = msg_send![ql_cls, sharedPreviewPanel];
        if panel.is_null() {
            return false;
        }
        let visible: Bool = msg_send![panel, isVisible];
        if !open_if_hidden && !visible.as_bool() {
            return true;
        }

        let same_path = QL_STATE.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|(_, current)| current == canonical)
        });
        if open_if_hidden && visible.as_bool() && same_path {
            let _: () = msg_send![panel, orderOut: std::ptr::null::<AnyObject>()];
            return true;
        }

        let ns_path = NSString::from_str(&canonical.to_string_lossy());
        let url = NSURL::fileURLWithPath(&ns_path);
        let ds_ptr: *const AnyObject = QL_STATE.with(|slot| {
            let mut guard = slot.borrow_mut();
            let ds = match guard.take() {
                Some((existing_ds, _)) => existing_ds,
                None => FjordQuickLookDataSource::new(mtm),
            };
            *ds.ivars().borrow_mut() = Some(url);
            let ptr = Retained::as_ptr(&ds) as *const AnyObject;
            *guard = Some((ds, canonical.to_path_buf()));
            ptr
        });

        let _: () = msg_send![panel, setDataSource: ds_ptr];
        let _: () = msg_send![panel, reloadData];
        if !visible.as_bool() {
            let _: () = msg_send![panel, makeKeyAndOrderFront: std::ptr::null::<AnyObject>()];
        }
        true
    }
}

/// Whether this platform supports moving local files to the OS Trash / Recycle Bin.
#[inline]
pub const fn supports_trash() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// Move a local file or directory to the OS Trash (macOS) or Recycle Bin (Windows).
#[cfg(target_os = "macos")]
pub fn trash_path(path: &Path) -> Result<(), String> {
    use objc2_foundation::{NSFileManager, NSString, NSURL};

    let ns_path = NSString::from_str(&path.to_string_lossy());
    let url = NSURL::fileURLWithPath(&ns_path);
    let fm = NSFileManager::defaultManager();
    fm.trashItemAtURL_resultingItemURL_error(&url, None)
        .map_err(|err| err.localizedDescription().to_string())
}

/// Move a local file or directory to the Windows Recycle Bin via `SHFileOperationW`.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn trash_path(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::UI::Shell::{
        FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHFILEOPSTRUCTW,
        SHFileOperationW,
    };
    use windows::core::PCWSTR;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide.push(0);

    let mut op = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(wide.as_ptr()),
        fFlags: (FOF_ALLOWUNDO.0 | FOF_NOCONFIRMATION.0 | FOF_NOERRORUI.0 | FOF_SILENT.0) as u16,
        ..Default::default()
    };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && !op.fAnyOperationsAborted.as_bool() {
        Ok(())
    } else {
        Err(format!("Recycle Bin operation failed (code {rc})"))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn trash_path(_path: &Path) -> Result<(), String> {
    Err("Move to Trash is not supported on this platform".to_string())
}

/// Rasterize a native OS file-type or folder icon as straight (non-premultiplied) BGRA pixels
/// `(width, height, bgra_bytes)` ready for `gpui::RenderImage`.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn os_file_type_icon_bgra(
    is_dir: bool,
    ext: Option<&str>,
    size_px: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    use objc2::{AnyThread, Message};
    use objc2_app_kit::{
        NSBitmapFormat, NSBitmapImageRep, NSCompositingOperation, NSGraphicsContext, NSWorkspace,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
    use objc2_uniform_type_identifiers::{UTType, UTTypeData, UTTypeFolder};

    let side = size_px.clamp(16, 128) as isize;
    let workspace = NSWorkspace::sharedWorkspace();
    let ut = if is_dir {
        // SAFETY: `UTTypeFolder` is a static UniformTypeIdentifiers constant.
        unsafe { UTTypeFolder.retain() }
    } else {
        ext.filter(|e| !e.is_empty() && e.len() <= 16)
            .and_then(|e| UTType::typeWithFilenameExtension(&NSString::from_str(e)))
            .unwrap_or_else(|| {
                // SAFETY: `UTTypeData` is a static UniformTypeIdentifiers constant.
                unsafe { UTTypeData.retain() }
            })
    };
    let icon = workspace.iconForContentType(&ut);
    let color_space = NSString::from_str("NSCalibratedRGBColorSpace");

    let rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bitmapFormat_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            side,
            side,
            8,
            4,
            true,
            false,
            &color_space,
            NSBitmapFormat::empty(),
            side * 4,
            32,
        )?
    };
    let gfx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
    let prev_ctx = NSGraphicsContext::currentContext();
    NSGraphicsContext::setCurrentContext(Some(&gfx));
    icon.drawInRect_fromRect_operation_fraction(
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(side as f64, side as f64)),
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0)),
        NSCompositingOperation::SourceOver,
        1.0,
    );
    gfx.flushGraphics();
    NSGraphicsContext::setCurrentContext(prev_ctx.as_deref());

    let data_ptr = rep.bitmapData();
    if data_ptr.is_null() {
        return None;
    }
    let byte_len = (side as usize) * (side as usize) * 4;
    let src = unsafe { std::slice::from_raw_parts(data_ptr, byte_len) };
    let mut out = vec![0u8; byte_len];
    for (dst_px, src_px) in out.as_chunks_mut::<4>().0.iter_mut().zip(src.as_chunks::<4>().0) {
        let a = src_px[3];
        let (r, g, b) = if a == 0 {
            (0, 0, 0)
        } else if a == 255 {
            (src_px[0], src_px[1], src_px[2])
        } else {
            let a32 = u32::from(a);
            let half = a32 / 2;
            (
                ((u32::from(src_px[0]) * 255 + half) / a32).min(255) as u8,
                ((u32::from(src_px[1]) * 255 + half) / a32).min(255) as u8,
                ((u32::from(src_px[2]) * 255 + half) / a32).min(255) as u8,
            )
        };
        dst_px[0] = b;
        dst_px[1] = g;
        dst_px[2] = r;
        dst_px[3] = a;
    }
    Some((side as u32, side as u32, out))
}

/// Rasterize a native Windows Shell file-type or folder icon as straight BGRA pixels.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn os_file_type_icon_bgra(
    is_dir: bool,
    ext: Option<&str>,
    size_px: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC,
        GetDIBits, GetObjectW, ReleaseDC,
    };
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
    use windows::Win32::UI::Shell::{
        SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SMALLICON, SHGFI_USEFILEATTRIBUTES,
        SHGetFileInfoW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
    use windows::core::PCWSTR;

    let side = size_px.clamp(16, 64);
    let probe = if is_dir {
        "folder".to_string()
    } else if let Some(e) = ext.filter(|e| !e.is_empty() && e.len() <= 16) {
        format!("file.{e}")
    } else {
        "file".to_string()
    };
    let mut wide: Vec<u16> = std::ffi::OsStr::new(&probe).encode_wide().collect();
    wide.push(0);

    let attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let size_flag = if side <= 16 {
        SHGFI_SMALLICON
    } else {
        SHGFI_LARGEICON
    };

    unsafe {
        let mut sfi = SHFILEINFOW::default();
        let res = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            attrs,
            Some(&mut sfi),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_USEFILEATTRIBUTES | SHGFI_ICON | size_flag,
        );
        if res == 0 || sfi.hIcon.is_invalid() {
            return None;
        }
        let hicon = sfi.hIcon;
        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        let mut bm = BITMAP::default();
        let got_bm = !icon_info.hbmColor.is_invalid()
            && GetObjectW(
                icon_info.hbmColor.into(),
                size_of::<BITMAP>() as i32,
                Some((&mut bm as *mut BITMAP).cast::<c_void>()),
            ) > 0;
        let w = if got_bm && bm.bmWidth > 0 {
            bm.bmWidth as u32
        } else {
            side
        };
        let h = if got_bm && bm.bmHeight > 0 {
            bm.bmHeight as u32
        } else {
            side
        };

        let hdc = GetDC(None);
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
        let lines = if !icon_info.hbmColor.is_invalid() {
            GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                h,
                Some(pixels.as_mut_ptr().cast::<c_void>()),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };
        ReleaseDC(None, hdc);
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor.into());
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
        let _ = DestroyIcon(hicon);
        if lines <= 0 {
            return None;
        }
        Some((w, h, pixels))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn os_file_type_icon_bgra(
    _is_dir: bool,
    _ext: Option<&str>,
    _size_px: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    None
}

/// Write local file paths to the OS clipboard as native file objects (compatible with Finder /
/// Windows File Explorer `Cmd+V` / `Ctrl+V`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn write_clipboard_files(paths: &[PathBuf]) -> bool {
    use objc2::rc::Retained;
    use objc2::runtime::ProtocolObject;
    use objc2_app_kit::{NSPasteboard, NSPasteboardWriting};
    use objc2_foundation::{NSArray, NSString, NSURL};

    if paths.is_empty() {
        return false;
    }
    let urls: Vec<Retained<NSURL>> = paths
        .iter()
        .map(|p| {
            let ns = NSString::from_str(&p.to_string_lossy());
            NSURL::fileURLWithPath(&ns)
        })
        .collect();
    let writers: Vec<&ProtocolObject<dyn NSPasteboardWriting>> = urls
        .iter()
        .map(|u| ProtocolObject::<dyn NSPasteboardWriting>::from_ref(&**u))
        .collect();
    let arr = NSArray::from_slice(&writers);
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    pb.writeObjects(&arr)
}

/// Read local file paths from the OS clipboard (e.g. files copied in Finder).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn read_clipboard_files() -> Vec<PathBuf> {
    use objc2::ClassType;
    use objc2::runtime::AnyObject;
    use objc2_app_kit::{NSPasteboard, NSPasteboardURLReadingFileURLsOnlyKey};
    use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSURL};

    let pb = NSPasteboard::generalPasteboard();
    let classes = NSArray::from_slice(&[NSURL::class()]);
    let yes = NSNumber::new_bool(true);
    let objects = unsafe {
        let yes_obj: &AnyObject = &*(objc2::rc::Retained::as_ptr(&yes) as *const AnyObject);
        let opts = NSDictionary::from_slices(&[NSPasteboardURLReadingFileURLsOnlyKey], &[yes_obj]);
        pb.readObjectsForClasses_options(&classes, Some(&opts))
    };
    let Some(objects) = objects else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for idx in 0..objects.count() {
        let obj = objects.objectAtIndex(idx);
        if let Ok(url) = obj.downcast::<NSURL>()
            && let Some(p) = url.path()
        {
            out.push(PathBuf::from(p.to_string()));
        }
    }
    out
}

/// Write local file paths to the Windows clipboard as `CF_HDROP`.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn write_clipboard_files(paths: &[PathBuf]) -> bool {
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Foundation::{GlobalFree, HANDLE, POINT};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows::Win32::System::Ole::CF_HDROP;
    use windows::Win32::UI::Shell::DROPFILES;
    use windows::core::BOOL;

    if paths.is_empty() {
        return false;
    }
    let mut wide: Vec<u16> = Vec::new();
    for p in paths {
        wide.extend(p.as_os_str().encode_wide());
        wide.push(0);
    }
    wide.push(0);

    let header = DROPFILES {
        pFiles: size_of::<DROPFILES>() as u32,
        pt: POINT { x: 0, y: 0 },
        fNC: BOOL(0),
        fWide: BOOL(1),
    };
    let total = size_of::<DROPFILES>() + wide.len() * 2;
    unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let Ok(hglobal) = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total) else {
            let _ = CloseClipboard();
            return false;
        };
        let ptr = GlobalLock(hglobal);
        if ptr.is_null() {
            let _ = GlobalFree(Some(hglobal));
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(
            (&header as *const DROPFILES).cast::<u8>(),
            ptr.cast::<u8>(),
            size_of::<DROPFILES>(),
        );
        std::ptr::copy_nonoverlapping(
            wide.as_ptr().cast::<u8>(),
            ptr.cast::<u8>().add(size_of::<DROPFILES>()),
            wide.len() * 2,
        );
        let _ = GlobalUnlock(hglobal);
        let ok = SetClipboardData(u32::from(CF_HDROP.0), Some(HANDLE(hglobal.0))).is_ok();
        if !ok {
            let _ = GlobalFree(Some(hglobal));
        }
        let _ = CloseClipboard();
        ok
    }
}

/// Read local file paths from the Windows clipboard (`CF_HDROP`).
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn read_clipboard_files() -> Vec<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Ole::CF_HDROP;
    use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};

    let mut out = Vec::new();
    unsafe {
        if OpenClipboard(None).is_err() {
            return out;
        }
        if let Ok(handle) = GetClipboardData(u32::from(CF_HDROP.0))
            && !handle.is_invalid()
        {
            let hdrop = HDROP(handle.0);
            let count = DragQueryFileW(hdrop, u32::MAX, None);
            for idx in 0..count {
                let len = DragQueryFileW(hdrop, idx, None) as usize;
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; len + 1];
                let copied = DragQueryFileW(hdrop, idx, Some(&mut buf)) as usize;
                if copied > 0 {
                    out.push(PathBuf::from(OsString::from_wide(&buf[..copied])));
                }
            }
        }
        let _ = CloseClipboard();
    }
    out
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn write_clipboard_files(_paths: &[PathBuf]) -> bool {
    false
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn read_clipboard_files() -> Vec<PathBuf> {
    Vec::new()
}

/// Display or clear a native OS transfer progress bar on the macOS Dock icon or Windows Taskbar
/// button. Pass `Some(0.0..=1.0)` while transfers are active, or `None` when idle.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn set_transfer_progress(_window: Option<&Window>, fraction: Option<f64>) {
    use std::cell::RefCell;

    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2_app_kit::{
        NSApplication, NSImageView, NSProgressIndicator, NSProgressIndicatorStyle,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize};

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };

    thread_local! {
        static DOCK_BAR: RefCell<Option<Retained<NSProgressIndicator>>> =
            const { RefCell::new(None) };
    }

    let app = NSApplication::sharedApplication(mtm);
    let dock_tile = app.dockTile();
    match fraction {
        None => {
            let had_bar = DOCK_BAR.with(|slot| slot.borrow_mut().take().is_some());
            if had_bar {
                dock_tile.setContentView(None);
                dock_tile.display();
            }
        }
        Some(raw_frac) => {
            let clamped = raw_frac.clamp(0.0, 1.0);
            DOCK_BAR.with(|slot| {
                let mut guard = slot.borrow_mut();
                if let Some(bar) = guard.as_ref() {
                    bar.setDoubleValue(clamped);
                    dock_tile.display();
                    return;
                }
                let size = dock_tile.size();
                let tile_rect = NSRect::new(NSPoint::new(0.0, 0.0), size);
                let icon_view = NSImageView::initWithFrame(mtm.alloc(), tile_rect);
                if let Some(app_icon) = app.applicationIconImage() {
                    icon_view.setImage(Some(&app_icon));
                }
                let pad_x = (size.width * 0.08).max(6.0);
                let bar_h = (size.height * 0.14).max(12.0);
                let bar_rect = NSRect::new(
                    NSPoint::new(pad_x, pad_x),
                    NSSize::new((size.width - pad_x * 2.0).max(20.0), bar_h),
                );
                let bar = NSProgressIndicator::initWithFrame(mtm.alloc(), bar_rect);
                bar.setStyle(NSProgressIndicatorStyle::Bar);
                bar.setIndeterminate(false);
                bar.setMinValue(0.0);
                bar.setMaxValue(1.0);
                bar.setDoubleValue(clamped);
                icon_view.addSubview(&bar);
                dock_tile.setContentView(Some(&icon_view));
                dock_tile.display();
                *guard = Some(bar);
            });
        }
    }
}

/// Display or clear a native Windows Taskbar progress indicator via `ITaskbarList3`.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub fn set_transfer_progress(window: Option<&Window>, fraction: Option<f64>) {
    use std::ffi::c_void;

    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Shell::{ITaskbarList3, TBPF_NOPROGRESS, TBPF_NORMAL, TaskbarList};

    let Some(window) = window else {
        return;
    };
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = HWND(win32.hwnd.get() as *mut c_void);
    unsafe {
        if let Ok(taskbar) = CoCreateInstance::<_, ITaskbarList3>(&TaskbarList, None, CLSCTX_INPROC_SERVER) {
            let _ = taskbar.HrInit();
            match fraction {
                Some(frac) => {
                    let completed = (frac.clamp(0.0, 1.0) * 1000.0).round() as u64;
                    let _ = taskbar.SetProgressState(hwnd, TBPF_NORMAL);
                    let _ = taskbar.SetProgressValue(hwnd, completed, 1000);
                }
                None => {
                    let _ = taskbar.SetProgressState(hwnd, TBPF_NOPROGRESS);
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn set_transfer_progress(_window: Option<&Window>, _fraction: Option<f64>) {}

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

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn os_file_type_icons_rasterize_non_empty_bgra() {
        let (fw, fh, folder) = os_file_type_icon_bgra(true, None, 32).expect("folder icon");
        assert!(fw > 0 && fh > 0);
        assert_eq!(folder.len(), (fw as usize) * (fh as usize) * 4);
        assert!(folder.as_chunks::<4>().0.iter().any(|px| px[3] > 0));

        let (tw, th, txt) = os_file_type_icon_bgra(false, Some("txt"), 32).expect("txt icon");
        assert!(tw > 0 && th > 0);
        assert_eq!(txt.len(), (tw as usize) * (th as usize) * 4);
        assert!(txt.as_chunks::<4>().0.iter().any(|px| px[3] > 0));
    }
}
