//! Native OS drag-and-drop for SFTP (macOS `NSDraggingSession` + `NSFilePromiseProvider` and
//! Windows OLE `DoDragDrop` + `CF_HDROP` / `CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS`),
//! with a GPUI drag preview fallback only on platforms without native drag support (Linux).

use super::*;

/// Pointer movement distance (logical pixels) after left mouse down before initiating a native
/// OS drag session.
#[cfg(any(test, target_os = "macos", target_os = "windows"))]
pub(super) const NATIVE_DRAG_THRESHOLD_PX: f32 = 5.0;

#[derive(Clone)]
pub(super) enum SftpDragItems {
    Remote {
        remote_base: String,
        entries: Vec<SftpEntry>,
        session: SftpSession,
        #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
        max_concurrent: usize,
        worker_tx: async_channel::Sender<WorkerEvent>,
    },
    Local {
        paths: Vec<(PathBuf, bool)>,
    },
}

#[derive(Clone)]
pub(super) struct SftpDragPayload {
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) source_side: PaneSide,
    pub(super) items: SftpDragItems,
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) primary_label: String,
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) primary_is_dir: bool,
    pub(super) count: usize,
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) theme: Theme,
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) ui_font_family: SharedString,
}

impl SftpDragPayload {
    #[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
    pub(super) fn to_local_external_payload(&self) -> Option<gpui::ExternalDragPayload> {
        let SftpDragItems::Local { paths } = &self.items else {
            return None;
        };
        if paths.is_empty() {
            return None;
        }
        Some(gpui::ExternalDragPayload::Files(gpui::FileDragPaths::new(
            paths.iter().cloned(),
        )))
    }
}

/// Window-space hitbox for a single visible folder row inside the target SFTP pane.
#[derive(Debug, Clone)]
pub(super) struct TargetFolderHitbox {
    pub(super) bounds: Bounds<Pixels>,
    pub(super) raw_name: String,
    #[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
    pub(super) display_name: String,
}

/// Snapshot of the opposite pane's drop zone and visible folder rows captured when a native OS
/// drag begins so the OS overlay can highlight individual folders live at 120 FPS and resolve
/// the exact target subfolder on drop (even during modal drag run-loop modes).
#[derive(Debug, Clone)]
pub(super) struct NativeDropTargetSpec {
    pub(super) target_side: PaneSide,
    pub(super) pane_bounds: Bounds<Pixels>,
    #[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
    pub(super) current_dir_display: String,
    pub(super) folder_rows: Vec<TargetFolderHitbox>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) accent_rgba: [f64; 4],
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) accent_fg_rgba: [f64; 4],
}

impl NativeDropTargetSpec {
    pub(super) fn folder_index_at(&self, pos: Point<Pixels>) -> Option<usize> {
        self.folder_rows.iter().position(|f| f.bounds.contains(&pos))
    }

    pub(super) fn folder_name_at(&self, pos: Point<Pixels>) -> Option<String> {
        self.folder_index_at(pos)
            .map(|i| self.folder_rows[i].raw_name.clone())
    }

    #[cfg(any(test, target_os = "macos"))]
    pub(super) fn pill_label(&self, folder_idx: Option<usize>, count: usize) -> String {
        let items_word = if count == 1 {
            "1 item".to_string()
        } else {
            format!("{count} items")
        };
        let dest = folder_idx
            .and_then(|i| self.folder_rows.get(i))
            .map(|f| f.display_name.as_str())
            .unwrap_or(self.current_dir_display.as_str());
        match self.target_side {
            PaneSide::Remote => format!("↑ Upload {items_word} to {dest}"),
            PaneSide::Local => format!("↓ Download {items_word} to {dest}"),
        }
    }
}

/// Synchronous main-thread callback used on Windows to update SFTP drop-target highlights live
/// during Win32 OLE's modal `DoDragDrop` loop (while GPUI's foreground async task queue is paused).
pub(super) type NativeHoverCallback = Box<dyn FnMut(Option<(PaneSide, Point<Pixels>)>)>;

/// Events emitted back to `SftpBrowserView` while an OS-native drag session is active.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
pub(super) enum NativeDragEvent {
    /// User released a native drag onto the opposite pane (or a specific subfolder row inside it).
    DropOnTarget {
        target_side: PaneSide,
        target_folder: Option<String>,
        payload: Box<SftpDragPayload>,
    },
    /// The native OS drag session finished (either completed or cancelled).
    Ended,
}

/// Active visual drop target highlighted while dragging over a pane or a specific folder row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DropTargetState {
    pub(super) side: PaneSide,
    /// When hovering directly over a folder row inside `side`, targets that subfolder instead of
    /// the pane's current working directory.
    pub(super) folder_row_idx: Option<usize>,
    pub(super) folder_name: Option<String>,
    pub(super) label: String,
}

/// Drag value passed through GPUI's `on_drag` / `on_drop` / `on_drag_move` on platforms without
/// native drag-session initiation (Linux).
#[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
#[derive(Clone)]
pub(super) struct SftpDragHandle {
    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    pub(super) source_side: PaneSide,
    candidate_slot: Rc<RefCell<Option<SftpDragPayload>>>,
    frozen: Rc<RefCell<Option<SftpDragPayload>>>,
}

#[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
impl SftpDragHandle {
    pub(super) fn new(
        source_side: PaneSide,
        candidate_slot: Rc<RefCell<Option<SftpDragPayload>>>,
    ) -> Self {
        Self {
            source_side,
            candidate_slot,
            frozen: Rc::new(RefCell::new(None)),
        }
    }

    /// Freeze the current candidate payload into this drag instance when the drag begins.
    pub(super) fn freeze_from_candidate(&self) -> Option<SftpDragPayload> {
        let payload = self.candidate_slot.borrow().clone();
        *self.frozen.borrow_mut() = payload.clone();
        payload
    }

    /// Read the frozen drag payload (falling back to the candidate slot if not yet frozen).
    pub(super) fn payload(&self) -> Option<SftpDragPayload> {
        self.frozen
            .borrow()
            .clone()
            .or_else(|| self.candidate_slot.borrow().clone())
    }
}

/// Visual floating badge rendered under the cursor on platforms without native drag sessions.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(super) struct SftpDragPreview {
    label: String,
    count: usize,
    is_dir: bool,
    source_side: PaneSide,
    cursor_offset: Point<Pixels>,
    theme: Theme,
    ui_font_family: SharedString,
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl SftpDragPreview {
    pub(super) fn from_payload(payload: &SftpDragPayload, cursor_offset: Point<Pixels>) -> Self {
        Self {
            label: payload.primary_label.clone(),
            count: payload.count,
            is_dir: payload.primary_is_dir,
            source_side: payload.source_side,
            cursor_offset,
            theme: payload.theme.clone(),
            ui_font_family: payload.ui_font_family.clone(),
        }
    }

    pub(super) fn empty() -> Self {
        Self {
            label: String::new(),
            count: 0,
            is_dir: false,
            source_side: PaneSide::Remote,
            cursor_offset: Point::default(),
            theme: Theme::default(),
            ui_font_family: SharedString::from(".SystemUIFont"),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl Render for SftpDragPreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        if self.count == 0 {
            return div().into_any_element();
        }
        let theme = &self.theme;
        let badge_text = if self.count > 1 {
            Some(self.count.to_string())
        } else {
            None
        };
        let glyph = if self.is_dir { "📁" } else { "📄" };
        let side_tag = match self.source_side {
            PaneSide::Remote => "REMOTE",
            PaneSide::Local => "LOCAL",
        };

        div()
            .relative()
            .left(self.cursor_offset.x - px(14.0))
            .top(self.cursor_offset.y - px(14.0))
            .px(px(10.0))
            .py(px(6.0))
            .max_w(px(280.0))
            .rounded(px(8.0))
            .bg(theme.modal_bg().opacity(0.96))
            .border_1()
            .border_color(theme.accent)
            .shadow_lg()
            .font_family(self.ui_font_family.clone())
            .flex()
            .items_center()
            .gap(px(7.0))
            .child(div().flex_none().text_size(px(12.0)).child(glyph))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.text_primary)
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(self.label.clone()),
            )
            .when_some(badge_text, |row, count_str| {
                row.child(
                    div()
                        .flex_none()
                        .px(px(6.0))
                        .py(px(1.0))
                        .rounded(px(9.0))
                        .bg(theme.accent)
                        .text_size(px(10.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.accent_fg)
                        .child(count_str),
                )
            })
            .child(
                div()
                    .flex_none()
                    .text_size(px(9.5))
                    .text_color(theme.text_muted)
                    .child(side_tag),
            )
            .into_any_element()
    }
}

/// Returns `true` when the pointer moved past `NATIVE_DRAG_THRESHOLD_PX` from `start`.
#[inline]
pub(super) fn exceeded_drag_threshold(start: Point<Pixels>, current: Point<Pixels>) -> bool {
    let dx = f32::from(current.x) - f32::from(start.x);
    let dy = f32::from(current.y) - f32::from(start.y);
    dx * dx + dy * dy >= NATIVE_DRAG_THRESHOLD_PX * NATIVE_DRAG_THRESHOLD_PX
}

/// Start a native OS drag session immediately from the SFTP file list for either Local or Remote
/// files. Returns a channel receiving hover/drop/end events when the session starts.
///
/// - On macOS: starts AppKit's `NSDraggingSession` (`NSURL` for local files; `NSFilePromiseProvider`
///   plus a transient transparent drop-overlay `NSView` for remote files so dragging out to Finder
///   and back into Fjord's Local pane works seamlessly in one native gesture).
/// - On Windows: starts Win32 OLE `DoDragDrop` on the foreground executor (`CF_HDROP` for local
///   files; `CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` `IStream` for remote files).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn start_native_drag(
    window: &Window,
    payload: SftpDragPayload,
    target_spec: Option<NativeDropTargetSpec>,
    _on_hover: Option<NativeHoverCallback>,
    _cx: &App,
) -> Option<async_channel::Receiver<NativeDragEvent>> {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr::{self, NonNull};

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, ProtocolObject};
    use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, Message, define_class};
    use objc2_app_kit::{
        NSApplication, NSBezierPath, NSColor, NSDragOperation, NSDraggingContext,
        NSDraggingDestination, NSDraggingFormation, NSDraggingImageComponent,
        NSDraggingImageComponentIconKey, NSDraggingInfo, NSDraggingItem, NSDraggingSession,
        NSDraggingSource, NSEvent, NSEventModifierFlags, NSEventType, NSFilePromiseProvider,
        NSFilePromiseProviderDelegate, NSFilePromiseReceiver, NSFont, NSFontAttributeName,
        NSForegroundColorAttributeName, NSPasteboardTypeFileURL, NSPasteboardWriting,
        NSStringDrawing, NSView, NSWorkspace,
    };
    use objc2_foundation::{
        NSArray, NSDictionary, NSError, NSLocalizedDescriptionKey, NSObject, NSObjectProtocol,
        NSOperationQueue, NSPoint, NSRect, NSSize, NSString, NSURL,
    };
    use objc2_uniform_type_identifiers::{UTType, UTTypeData, UTTypeFolder};
    use parking_lot::Mutex;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let mtm = MainThreadMarker::new()?;
    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return None;
    };

    // SAFETY: `gpui_platform_macos` returns a live `NSView` pointer on the main AppKit thread.
    let view_ptr = appkit.ns_view.as_ptr().cast::<NSView>();
    let ns_view = unsafe { Retained::retain(view_ptr)? };
    let ns_window = ns_view.window()?;

    let app = NSApplication::sharedApplication(mtm);
    let drag_event: Retained<NSEvent> = match app.currentEvent() {
        Some(ev)
            if matches!(
                ev.r#type(),
                NSEventType::LeftMouseDragged | NSEventType::LeftMouseDown
            ) =>
        {
            ev
        }
        _ => {
            let loc = ns_window.mouseLocationOutsideOfEventStream();
            NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
                NSEventType::LeftMouseDragged,
                loc,
                NSEventModifierFlags::empty(),
                0.0,
                ns_window.windowNumber(),
                None,
                0,
                1,
                1.0,
            )?
        }
    };

    struct SessionPool {
        template: SftpSession,
        idle: Mutex<Vec<SftpSession>>,
    }

    impl SessionPool {
        fn new(template: SftpSession) -> Self {
            Self {
                template,
                idle: Mutex::new(Vec::new()),
            }
        }

        fn acquire(self: &Arc<Self>) -> PooledSession {
            let session = self
                .idle
                .lock()
                .pop()
                .unwrap_or_else(|| self.template.clone_for_worker());
            PooledSession {
                pool: Arc::clone(self),
                session: Some(session),
            }
        }
    }

    struct PooledSession {
        pool: Arc<SessionPool>,
        session: Option<SftpSession>,
    }

    impl PooledSession {
        fn get(&self) -> &SftpSession {
            self.session.as_ref().expect("pooled session live")
        }
    }

    impl Drop for PooledSession {
        fn drop(&mut self) {
            if let Some(session) = self.session.take() {
                let mut idle = self.pool.idle.lock();
                if idle.len() < MAX_WORKER_POOL_CAP {
                    idle.push(session);
                }
            }
        }
    }

    struct PromiseIvars {
        remote_path: String,
        safe_name: String,
        is_dir: bool,
        size: u64,
        mtime: Option<u64>,
        session_pool: Arc<SessionPool>,
        op_queue: Retained<NSOperationQueue>,
        worker_tx: async_channel::Sender<WorkerEvent>,
    }

    fn make_ns_error(message: &str) -> Retained<NSError> {
        let domain = NSString::from_str("app.fjord.sftp");
        let desc = NSString::from_str(message);
        // SAFETY: `NSLocalizedDescriptionKey` is a static Foundation constant and `desc` is a valid NSString.
        unsafe {
            let desc_obj: &AnyObject = &*(Retained::as_ptr(&desc) as *const AnyObject);
            let dict = NSDictionary::from_slices(&[NSLocalizedDescriptionKey], &[desc_obj]);
            NSError::errorWithDomain_code_userInfo(&domain, 1, Some(&dict))
        }
    }

    fn fulfill_promise_item(ivars: &PromiseIvars, dest_path: PathBuf) -> Result<(), String> {
        let pooled = ivars.session_pool.acquire();
        let session = pooled.get();

        if !ivars.is_dir {
            let id = Uuid::new_v4();
            let cancel = Arc::new(AtomicBool::new(false));
            let display_name = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&ivars.safe_name)
                .to_string();
            let _ = ivars.worker_tx.send_blocking(WorkerEvent::ExternalStarted {
                id,
                display_name,
                remote_path: ivars.remote_path.clone(),
                local_path: dest_path.clone(),
                total: Some(ivars.size),
                source_mtime: ivars.mtime,
                cancel_flag: Arc::clone(&cancel),
            });
            let progress_tx = ivars.worker_tx.clone();
            let res = session.download_file_to_path_streaming(
                ivars.remote_path.clone(),
                dest_path,
                TransferConflictPolicy::Overwrite,
                Some(ivars.size),
                ivars.mtime,
                Arc::clone(&cancel),
                |progress| {
                    let _ = progress_tx.try_send(WorkerEvent::Progress { id, progress });
                },
            );
            match res {
                Ok(outcome) => {
                    let _ = ivars.worker_tx.send_blocking(WorkerEvent::ExternalCompleted {
                        id,
                        outcome,
                    });
                    Ok(())
                }
                Err(error) => {
                    let cancelled = cancel.load(Ordering::Acquire)
                        || error.eq_ignore_ascii_case("Transfer cancelled");
                    let _ = ivars.worker_tx.send_blocking(WorkerEvent::ExternalFailed {
                        id,
                        error: error.clone(),
                        cancelled,
                    });
                    Err(error)
                }
            }
        } else {
            let dest_parent = dest_path
                .parent()
                .ok_or_else(|| format!("Invalid folder drop URL: {}", dest_path.display()))?;
            let dest_leaf = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("Invalid folder drop name: {}", dest_path.display()))?;
            let safe_leaf = sanitize_download_name(dest_leaf)?;
            let (local_root, _) = helpers::ensure_confined_dir_nofollow(
                dest_parent,
                std::slice::from_ref(&safe_leaf),
            )?;

            let dl_pooled = ivars.session_pool.acquire();
            let dl_session = dl_pooled.get();
            let folder_cancel = Arc::new(AtomicBool::new(false));
            let mut stream_err: Option<String> = None;

            session.walk_remote_tree_streaming(
                ivars.remote_path.clone(),
                Arc::clone(&folder_cancel),
                |_cur_dir, batch| {
                    for node in batch {
                        if folder_cancel.load(Ordering::Acquire) {
                            return false;
                        }
                        if node.is_dir {
                            if let Err(err) = helpers::ensure_confined_dir_nofollow(
                                &local_root,
                                &node.rel_components,
                            ) {
                                stream_err = Some(err);
                                return false;
                            }
                            continue;
                        }
                        let parent_segs =
                            &node.rel_components[..node.rel_components.len().saturating_sub(1)];
                        let Some(leaf_name) = node.rel_components.last() else {
                            continue;
                        };
                        let (local_parent, _) = match helpers::ensure_confined_dir_nofollow(
                            &local_root,
                            parent_segs,
                        ) {
                            Ok(v) => v,
                            Err(err) => {
                                stream_err = Some(err);
                                return false;
                            }
                        };
                        let file_dest = local_parent.join(leaf_name);
                        let label = format!("{safe_leaf}/{}", node.rel_components.join("/"));
                        let id = Uuid::new_v4();
                        let file_cancel = Arc::new(AtomicBool::new(false));
                        let _ = ivars.worker_tx.send_blocking(WorkerEvent::ExternalStarted {
                            id,
                            display_name: label,
                            remote_path: node.remote_path.clone(),
                            local_path: file_dest.clone(),
                            total: Some(node.size),
                            source_mtime: node.mtime,
                            cancel_flag: Arc::clone(&file_cancel),
                        });
                        let progress_tx = ivars.worker_tx.clone();
                        let res = dl_session.download_file_to_path_streaming(
                            node.remote_path,
                            file_dest,
                            TransferConflictPolicy::Overwrite,
                            Some(node.size),
                            node.mtime,
                            Arc::clone(&file_cancel),
                            |progress| {
                                let _ =
                                    progress_tx.try_send(WorkerEvent::Progress { id, progress });
                            },
                        );
                        match res {
                            Ok(outcome) => {
                                let _ =
                                    ivars.worker_tx.send_blocking(WorkerEvent::ExternalCompleted {
                                        id,
                                        outcome,
                                    });
                            }
                            Err(error) => {
                                let cancelled = file_cancel.load(Ordering::Acquire)
                                    || error.eq_ignore_ascii_case("Transfer cancelled");
                                let _ =
                                    ivars.worker_tx.send_blocking(WorkerEvent::ExternalFailed {
                                        id,
                                        error: error.clone(),
                                        cancelled,
                                    });
                                if cancelled {
                                    folder_cancel.store(true, Ordering::Release);
                                }
                                stream_err = Some(error);
                                return false;
                            }
                        }
                    }
                    true
                },
            )?;
            if let Some(err) = stream_err {
                return Err(err);
            }
            Ok(())
        }
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "FjordFilePromiseDelegate"]
        #[ivars = PromiseIvars]
        struct FjordFilePromiseDelegate;

        unsafe impl NSObjectProtocol for FjordFilePromiseDelegate {}

        unsafe impl NSFilePromiseProviderDelegate for FjordFilePromiseDelegate {
            #[unsafe(method_id(filePromiseProvider:fileNameForType:))]
            fn file_promise_provider_file_name_for_type(
                &self,
                _file_promise_provider: &NSFilePromiseProvider,
                _file_type: &NSString,
            ) -> Retained<NSString> {
                NSString::from_str(&self.ivars().safe_name)
            }

            #[unsafe(method(filePromiseProvider:writePromiseToURL:completionHandler:))]
            fn file_promise_provider_write_promise_to_url_completion_handler(
                &self,
                _file_promise_provider: &NSFilePromiseProvider,
                url: &NSURL,
                completion_handler: &block2::DynBlock<dyn Fn(*mut NSError)>,
            ) {
                let result = match url.path() {
                    Some(ns_path) => {
                        fulfill_promise_item(self.ivars(), PathBuf::from(ns_path.to_string()))
                    }
                    None => Err("Finder did not provide a valid file URL for promise".to_string()),
                };
                match result {
                    Ok(()) => completion_handler.call((ptr::null_mut(),)),
                    Err(msg) => {
                        let err = make_ns_error(&msg);
                        completion_handler.call((Retained::as_ptr(&err) as *mut NSError,));
                    }
                }
            }

            #[unsafe(method_id(operationQueueForFilePromiseProvider:))]
            fn operation_queue_for_file_promise_provider(
                &self,
                _file_promise_provider: &NSFilePromiseProvider,
            ) -> Retained<NSOperationQueue> {
                self.ivars().op_queue.clone()
            }
        }
    );

    impl FjordFilePromiseDelegate {
        fn new(ivars: PromiseIvars) -> Retained<Self> {
            let this = Self::alloc().set_ivars(ivars);
            // SAFETY: `NSObject::init` initializes the newly allocated delegate.
            unsafe { objc2::msg_send![super(this), init] }
        }
    }

    struct OverlayIvars {
        target: NativeDropTargetSpec,
        payload: RefCell<Option<SftpDragPayload>>,
        count: usize,
        hovered_pane: Cell<bool>,
        hovered_folder_idx: Cell<Option<usize>>,
        event_tx: async_channel::Sender<NativeDragEvent>,
    }

    // Transient transparent flipped subview mounted strictly for the lifetime of an active
    // in-app `NSDraggingSession` (both Remote -> Local and Local -> Remote). Renders live
    // target-pane border, per-folder row highlight, and destination pill directly inside AppKit's
    // `NSEventTrackingRunLoopMode` (where GCD main queue is paused) and delivers the exact
    // resolved folder drop back to Fjord over an unbounded channel.
    define_class!(
        #[unsafe(super(NSView))]
        #[thread_kind = MainThreadOnly]
        #[name = "FjordDropOverlayView"]
        #[ivars = OverlayIvars]
        struct FjordDropOverlayView;

        unsafe impl NSObjectProtocol for FjordDropOverlayView {}

        impl FjordDropOverlayView {
            #[unsafe(method(isFlipped))]
            fn is_flipped(&self) -> objc2::runtime::Bool {
                objc2::runtime::Bool::YES
            }

            #[unsafe(method(drawRect:))]
            fn draw_rect(&self, _dirty: NSRect) {
                let iv = self.ivars();
                if !iv.hovered_pane.get() {
                    return;
                }
                let [ar, ag, ab, aa] = iv.target.accent_rgba;
                let [fr, fg, fb, fa] = iv.target.accent_fg_rgba;

                // 1. Target pane accent border
                let pb = iv.target.pane_bounds;
                let pane_rect = NSRect::new(
                    NSPoint::new(
                        f32::from(pb.origin.x) as f64 + 0.75,
                        f32::from(pb.origin.y) as f64 + 0.75,
                    ),
                    NSSize::new(
                        (f32::from(pb.size.width) as f64 - 1.5).max(0.0),
                        (f32::from(pb.size.height) as f64 - 1.5).max(0.0),
                    ),
                );
                let border_color = NSColor::colorWithRed_green_blue_alpha(ar, ag, ab, aa);
                border_color.setStroke();
                let border_path =
                    NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(pane_rect, 8.0, 8.0);
                border_path.setLineWidth(1.5);
                border_path.stroke();

                // 2. Highlighted folder row box (when hovering directly over a subfolder row)
                let folder_idx = iv.hovered_folder_idx.get();
                if let Some(idx) = folder_idx
                    && let Some(row) = iv.target.folder_rows.get(idx)
                {
                    let rb = row.bounds;
                    let row_rect = NSRect::new(
                        NSPoint::new(f32::from(rb.origin.x) as f64, f32::from(rb.origin.y) as f64),
                        NSSize::new(
                            f32::from(rb.size.width) as f64,
                            f32::from(rb.size.height) as f64,
                        ),
                    );
                    let row_fill = NSColor::colorWithRed_green_blue_alpha(ar, ag, ab, 0.18);
                    row_fill.setFill();
                    let row_path =
                        NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(row_rect, 5.0, 5.0);
                    row_path.fill();
                    border_color.setStroke();
                    row_path.setLineWidth(1.5);
                    row_path.stroke();
                }

                // 3. Floating destination pill at bottom center of target pane
                let label = iv.target.pill_label(folder_idx, iv.count);
                let ns_label = NSString::from_str(&label);
                let font = NSFont::systemFontOfSize(11.5);
                let text_color = NSColor::colorWithRed_green_blue_alpha(fr, fg, fb, fa);
                unsafe {
                    let font_obj: &AnyObject = &*(Retained::as_ptr(&font) as *const AnyObject);
                    let color_obj: &AnyObject =
                        &*(Retained::as_ptr(&text_color) as *const AnyObject);
                    let attrs = NSDictionary::from_slices(
                        &[NSFontAttributeName, NSForegroundColorAttributeName],
                        &[font_obj, color_obj],
                    );
                    let text_size = ns_label.sizeWithAttributes(Some(&attrs));
                    let pad_x = 12.0;
                    let pad_y = 6.0;
                    let pill_w = (text_size.width + pad_x * 2.0)
                        .min((f32::from(pb.size.width) as f64 - 24.0).max(40.0));
                    let pill_h = text_size.height + pad_y * 2.0;
                    let pill_x = f32::from(pb.origin.x) as f64
                        + ((f32::from(pb.size.width) as f64 - pill_w) * 0.5).max(8.0);
                    let pill_y = f32::from(pb.origin.y) as f64
                        + f32::from(pb.size.height) as f64
                        - pill_h
                        - 12.0;
                    let pill_rect = NSRect::new(
                        NSPoint::new(pill_x, pill_y),
                        NSSize::new(pill_w, pill_h),
                    );
                    let pill_bg = NSColor::colorWithRed_green_blue_alpha(ar, ag, ab, 0.96);
                    pill_bg.setFill();
                    let pill_path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
                        pill_rect, 8.0, 8.0,
                    );
                    pill_path.fill();
                    ns_label.drawAtPoint_withAttributes(
                        NSPoint::new(pill_x + pad_x, pill_y + pad_y),
                        Some(&attrs),
                    );
                }
            }
        }

        unsafe impl NSDraggingDestination for FjordDropOverlayView {
            #[unsafe(method(draggingEntered:))]
            fn dragging_entered(&self, sender: &ProtocolObject<dyn NSDraggingInfo>) -> NSDragOperation {
                self.handle_drag_hover(sender)
            }

            #[unsafe(method(draggingUpdated:))]
            fn dragging_updated(&self, sender: &ProtocolObject<dyn NSDraggingInfo>) -> NSDragOperation {
                self.handle_drag_hover(sender)
            }

            #[unsafe(method(draggingExited:))]
            fn dragging_exited(&self, _sender: Option<&ProtocolObject<dyn NSDraggingInfo>>) {
                let iv = self.ivars();
                let was_hovered = iv.hovered_pane.replace(false);
                let had_folder = iv.hovered_folder_idx.replace(None).is_some();
                if was_hovered || had_folder {
                    self.setNeedsDisplay(true);
                }
            }

            #[unsafe(method(performDragOperation:))]
            fn perform_drag_operation(
                &self,
                sender: &ProtocolObject<dyn NSDraggingInfo>,
            ) -> objc2::runtime::Bool {
                let pos = self.gpui_pos_from_info(sender);
                let iv = self.ivars();
                iv.hovered_pane.set(false);
                iv.hovered_folder_idx.set(None);
                self.setNeedsDisplay(true);
                if !iv.target.pane_bounds.contains(&pos) {
                    return objc2::runtime::Bool::NO;
                }
                let target_folder = iv.target.folder_name_at(pos);
                if let Some(payload) = iv.payload.borrow_mut().take() {
                    let _ = iv.event_tx.try_send(NativeDragEvent::DropOnTarget {
                        target_side: iv.target.target_side,
                        target_folder,
                        payload: Box::new(payload),
                    });
                    return objc2::runtime::Bool::YES;
                }
                objc2::runtime::Bool::NO
            }
        }
    );

    impl FjordDropOverlayView {
        fn new(mtm: MainThreadMarker, frame: NSRect, ivars: OverlayIvars) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(ivars);
            // SAFETY: `NSView::initWithFrame:` initializes the view with a valid frame.
            let view: Retained<Self> = unsafe { objc2::msg_send![super(this), initWithFrame: frame] };
            let promise_types = NSFilePromiseReceiver::readableDraggedTypes();
            let mut all_types: Vec<Retained<NSString>> =
                Vec::with_capacity(promise_types.count() + 1);
            for i in 0..promise_types.count() {
                all_types.push(promise_types.objectAtIndex(i));
            }
            // SAFETY: `NSPasteboardTypeFileURL` is a static AppKit pasteboard constant.
            unsafe {
                all_types.push(NSPasteboardTypeFileURL.retain());
            }
            let type_arr = NSArray::from_retained_slice(&all_types);
            view.registerForDraggedTypes(&type_arr);
            view
        }

        fn gpui_pos_from_info(&self, sender: &ProtocolObject<dyn NSDraggingInfo>) -> Point<Pixels> {
            // `self` overrides `isFlipped() -> YES` and spans the full content view, so
            // `convertPoint:fromView:nil` maps AppKit window coords directly into GPUI's
            // top-left window coordinate space.
            let win_pt = sender.draggingLocation();
            let view_pt = self.convertPoint_fromView(win_pt, None);
            point(px(view_pt.x as f32), px(view_pt.y as f32))
        }

        fn handle_drag_hover(&self, sender: &ProtocolObject<dyn NSDraggingInfo>) -> NSDragOperation {
            let pos = self.gpui_pos_from_info(sender);
            let iv = self.ivars();
            let in_pane = iv.target.pane_bounds.contains(&pos);
            let folder_idx = if in_pane {
                iv.target.folder_index_at(pos)
            } else {
                None
            };
            let prev_pane = iv.hovered_pane.replace(in_pane);
            let prev_folder = iv.hovered_folder_idx.replace(folder_idx);
            if prev_pane != in_pane || prev_folder != folder_idx {
                self.setNeedsDisplay(true);
            }
            if in_pane {
                NSDragOperation::Copy
            } else {
                NSDragOperation::None
            }
        }
    }

    struct DragSourceIvars {
        overlay: RefCell<Option<Retained<FjordDropOverlayView>>>,
        event_tx: async_channel::Sender<NativeDragEvent>,
    }

    thread_local! {
        static ACTIVE_DRAG_SOURCES: RefCell<HashMap<usize, Retained<FjordNativeDragSource>>> =
            RefCell::new(HashMap::new());
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "FjordNativeDragSource"]
        #[ivars = DragSourceIvars]
        struct FjordNativeDragSource;

        unsafe impl NSObjectProtocol for FjordNativeDragSource {}

        unsafe impl NSDraggingSource for FjordNativeDragSource {
            #[unsafe(method(draggingSession:sourceOperationMaskForDraggingContext:))]
            fn dragging_session_source_operation_mask_for_dragging_context(
                &self,
                _session: &NSDraggingSession,
                context: NSDraggingContext,
            ) -> NSDragOperation {
                match context {
                    NSDraggingContext::OutsideApplication
                    | NSDraggingContext::WithinApplication => NSDragOperation::Copy,
                    _ => NSDragOperation::Copy,
                }
            }

            #[unsafe(method(draggingSession:endedAtPoint:operation:))]
            fn dragging_session_ended_at_point_operation(
                &self,
                _session: &NSDraggingSession,
                _screen_point: NSPoint,
                _operation: NSDragOperation,
            ) {
                if let Some(overlay) = self.ivars().overlay.borrow_mut().take() {
                    overlay.removeFromSuperview();
                }
                let _ = self.ivars().event_tx.try_send(NativeDragEvent::Ended);
                let key = self as *const Self as usize;
                ACTIVE_DRAG_SOURCES.with(|map| {
                    map.borrow_mut().remove(&key);
                });
            }
        }
    );

    impl FjordNativeDragSource {
        fn new(
            mtm: MainThreadMarker,
            overlay: Option<Retained<FjordDropOverlayView>>,
            event_tx: async_channel::Sender<NativeDragEvent>,
        ) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(DragSourceIvars {
                overlay: RefCell::new(overlay),
                event_tx,
            });
            // SAFETY: `NSObject::init` initializes the newly allocated dragging source.
            unsafe { objc2::msg_send![super(this), init] }
        }
    }

    let make_icon_provider = |is_dir: bool, icon_ext: Option<String>| {
        RcBlock::new(move || {
            let component = NSDraggingImageComponent::draggingImageComponentWithKey(
                // SAFETY: `NSDraggingImageComponentIconKey` is a static AppKit constant.
                unsafe { NSDraggingImageComponentIconKey },
            );
            let workspace = NSWorkspace::sharedWorkspace();
            let ut = if is_dir {
                // SAFETY: `UTTypeFolder` is a static UniformTypeIdentifiers constant.
                unsafe { UTTypeFolder.retain() }
            } else {
                icon_ext
                    .as_deref()
                    .and_then(|ext| UTType::typeWithFilenameExtension(&NSString::from_str(ext)))
                    .unwrap_or_else(|| {
                        // SAFETY: `UTTypeData` is a static UniformTypeIdentifiers constant.
                        unsafe { UTTypeData.retain() }
                    })
            };
            let icon = workspace.iconForContentType(&ut);
            // SAFETY: `icon` is a valid `NSImage` (subclass of `NSObject`).
            unsafe {
                let icon_obj: &AnyObject = &*(Retained::as_ptr(&icon) as *const AnyObject);
                component.setContents(Some(icon_obj));
            }
            component.setFrame(NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(32.0, 32.0),
            ));
            let components = NSArray::from_retained_slice(&[component]);
            // SAFETY: `autorelease_return` returns a non-null autoreleased `NSArray*`.
            unsafe { NonNull::new_unchecked(Retained::autorelease_return(components)) }
        })
    };

    let location = ns_view.convertPoint_fromView(drag_event.locationInWindow(), None);
    let base_frame = NSRect::new(
        NSPoint::new(location.x - 16.0, location.y - 16.0),
        NSSize::new(32.0, 32.0),
    );

    let (event_tx, event_rx) = async_channel::unbounded::<NativeDragEvent>();
    let mut dragging_items: Vec<Retained<NSDraggingItem>> = Vec::new();

    match &payload.items {
        SftpDragItems::Local { paths } => {
            if paths.is_empty() {
                return None;
            }
            for (path, is_dir) in paths {
                let Ok(path_bytes) = CString::new(path.as_os_str().as_bytes()) else {
                    continue;
                };
                // SAFETY: `path_bytes` is a valid NUL-terminated C string alive for the call.
                let url = unsafe {
                    let raw = NonNull::new_unchecked(path_bytes.as_ptr().cast_mut());
                    NSURL::fileURLWithFileSystemRepresentation_isDirectory_relativeToURL(
                        raw, *is_dir, None,
                    )
                };
                let writer_proto: &ProtocolObject<dyn NSPasteboardWriting> =
                    ProtocolObject::from_ref(&*url);
                let item =
                    NSDraggingItem::initWithPasteboardWriter(NSDraggingItem::alloc(), writer_proto);
                item.setDraggingFrame(base_frame);

                let ext = if *is_dir {
                    None
                } else {
                    path.extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_string)
                };
                let image_provider = make_icon_provider(*is_dir, ext);
                // SAFETY: `image_provider` returns a valid autoreleased `NSArray<NSDraggingImageComponent>`.
                unsafe {
                    item.setImageComponentsProvider(Some(&image_provider));
                }
                dragging_items.push(item);
            }
        }
        SftpDragItems::Remote {
            remote_base,
            entries,
            session,
            max_concurrent,
            worker_tx,
        } => {
            if entries.is_empty() {
                return None;
            }
            let op_queue = NSOperationQueue::new();
            op_queue.setMaxConcurrentOperationCount(
                (*max_concurrent).clamp(1, MAX_WORKER_POOL_CAP) as isize,
            );
            let session_pool = Arc::new(SessionPool::new(session.clone_for_worker()));

            for entry in entries {
                if entry.is_symlink {
                    continue;
                }
                let Ok(safe_name) = sanitize_download_name(&entry.name) else {
                    continue;
                };
                let remote_path = join_remote_path(remote_base, &entry.name);
                let extension = if entry.is_dir {
                    None
                } else {
                    Path::new(&safe_name)
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_string)
                };
                let content_type = if entry.is_dir {
                    // SAFETY: `UTTypeFolder` is a static UniformTypeIdentifiers constant.
                    unsafe { UTTypeFolder.retain() }
                } else {
                    extension
                        .as_deref()
                        .and_then(|ext| UTType::typeWithFilenameExtension(&NSString::from_str(ext)))
                        .filter(|ut| !ut.isDynamic())
                        .unwrap_or_else(|| {
                            // SAFETY: `UTTypeData` is a static UniformTypeIdentifiers constant.
                            unsafe { UTTypeData.retain() }
                        })
                };
                let file_type_id = content_type.identifier();

                let delegate = FjordFilePromiseDelegate::new(PromiseIvars {
                    remote_path,
                    safe_name,
                    is_dir: entry.is_dir,
                    size: entry.size,
                    mtime: entry.mtime,
                    session_pool: Arc::clone(&session_pool),
                    op_queue: op_queue.clone(),
                    worker_tx: worker_tx.clone(),
                });
                let delegate_proto: &ProtocolObject<dyn NSFilePromiseProviderDelegate> =
                    ProtocolObject::from_ref(&*delegate);
                let provider = NSFilePromiseProvider::initWithFileType_delegate(
                    NSFilePromiseProvider::alloc(),
                    &file_type_id,
                    delegate_proto,
                );
                // Keep `delegate` strongly retained by `provider.userInfo` because
                // `provider.delegate` is weak.
                // SAFETY: `delegate` is a valid Objective-C object.
                unsafe {
                    let delegate_obj: &AnyObject =
                        &*(Retained::as_ptr(&delegate) as *const AnyObject);
                    provider.setUserInfo(Some(delegate_obj));
                }

                let writer_proto: &ProtocolObject<dyn NSPasteboardWriting> =
                    ProtocolObject::from_ref(&*provider);
                let item =
                    NSDraggingItem::initWithPasteboardWriter(NSDraggingItem::alloc(), writer_proto);
                item.setDraggingFrame(base_frame);

                let image_provider = make_icon_provider(entry.is_dir, extension);
                // SAFETY: `image_provider` returns a valid autoreleased `NSArray<NSDraggingImageComponent>`.
                unsafe {
                    item.setImageComponentsProvider(Some(&image_provider));
                }
                dragging_items.push(item);
            }
        }
    }

    if dragging_items.is_empty() {
        return None;
    }

    let drop_overlay = target_spec.map(|target| {
        let overlay = FjordDropOverlayView::new(
            mtm,
            ns_view.bounds(),
            OverlayIvars {
                target,
                payload: RefCell::new(Some(payload.clone())),
                count: payload.count,
                hovered_pane: Cell::new(false),
                hovered_folder_idx: Cell::new(None),
                event_tx: event_tx.clone(),
            },
        );
        ns_view.addSubview(&overlay);
        overlay
    });

    let items_array = NSArray::from_retained_slice(&dragging_items);
    let source = FjordNativeDragSource::new(mtm, drop_overlay, event_tx);
    let source_key = Retained::as_ptr(&source) as usize;
    let source_proto: &ProtocolObject<dyn NSDraggingSource> = ProtocolObject::from_ref(&*source);
    ACTIVE_DRAG_SOURCES.with(|map| {
        map.borrow_mut().insert(source_key, source.clone());
    });

    let drag_session =
        ns_view.beginDraggingSessionWithItems_event_source(&items_array, &drag_event, source_proto);
    drag_session.setAnimatesToStartingPositionsOnCancelOrFail(true);
    drag_session.setDraggingFormation(NSDraggingFormation::Pile);
    Some(event_rx)
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub(super) fn start_native_drag(
    window: &Window,
    payload: SftpDragPayload,
    target_spec: Option<NativeDropTargetSpec>,
    on_hover: Option<NativeHoverCallback>,
    cx: &App,
) -> Option<async_channel::Receiver<NativeDragEvent>> {
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::io::{Read, Seek, SeekFrom};
    use std::mem::{ManuallyDrop, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::AtomicBool;

    use parking_lot::Mutex;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::{
        DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC,
        E_NOTIMPL, FILETIME, GlobalFree, HGLOBAL, HWND, OLE_E_ADVISENOTSUPPORTED, POINT, S_FALSE,
        S_OK,
    };
    use windows::Win32::Graphics::Gdi::{InvalidateRect, ScreenToClient};
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
    use windows::Win32::System::Com::{
        DATADIR_GET, DVASPECT_CONTENT, FORMATETC, IAdviseSink, IDataObject, IDataObject_Impl,
        IEnumFORMATETC, IEnumSTATDATA, ISequentialStream_Impl, IStream, IStream_Impl, LOCKTYPE,
        STATFLAG, STATSTG, STGC, STGMEDIUM, STGMEDIUM_0, STGTY_STREAM, STREAM_SEEK,
        STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows::Win32::System::Ole::{
        CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, DoDragDrop, IDropSource,
        IDropSource_Impl, OleInitialize, OleUninitialize,
    };
    use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
    use windows::Win32::UI::Shell::{
        CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, DROPFILES, FD_ATTRIBUTES, FD_FILESIZE,
        FD_PROGRESSUI, FD_WRITESTIME, FILEDESCRIPTORW, FILEGROUPDESCRIPTORW, SHCreateStdEnumFmtEtc,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GA_ROOT, GetAncestor, GetCursorPos, IDC_ARROW, IDC_NO, LoadCursorW, SetCursor,
        WindowFromPoint,
    };
    use windows::core::{BOOL, Error, HRESULT, Ref, implement};

    thread_local! {
        static ACTIVE_WIN_DRAG_HOVER: RefCell<Option<NativeHoverCallback>> =
            const { RefCell::new(None) };
    }

    fn dispatch_win_hover(hwnd: HWND, hover: Option<(PaneSide, Point<Pixels>)>) {
        let mut cb = ACTIVE_WIN_DRAG_HOVER.with(|slot| slot.borrow_mut().take());
        if let Some(ref mut f) = cb {
            f(hover);
        }
        ACTIVE_WIN_DRAG_HOVER.with(|slot| {
            let mut guard = slot.borrow_mut();
            if guard.is_none() {
                *guard = cb;
            }
        });
        unsafe {
            let _ = InvalidateRect(Some(hwnd), None, false);
        }
    }

    const MK_LBUTTON: u32 = 0x0001;
    // Unix epoch (1970-01-01) expressed in 100ns ticks since Windows FILETIME epoch (1601-01-01).
    const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return None;
    };
    let hwnd_raw = win32.hwnd.get() as usize;
    let scale_factor = window.scale_factor().max(0.5);

    let is_empty = match &payload.items {
        SftpDragItems::Local { paths } => paths.is_empty(),
        SftpDragItems::Remote { entries, .. } => entries.is_empty(),
    };
    if is_empty {
        return None;
    }

    fn unix_secs_to_filetime(secs: Option<u64>) -> FILETIME {
        let Some(s) = secs else {
            return FILETIME::default();
        };
        let ticks = s.saturating_mul(10_000_000).saturating_add(FILETIME_UNIX_EPOCH);
        FILETIME {
            dwLowDateTime: (ticks & 0xffff_ffff) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        }
    }

    fn alloc_hglobal_bytes(bytes: &[u8]) -> windows::core::Result<HGLOBAL> {
        unsafe {
            let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len())?;
            let ptr = GlobalLock(hglobal);
            if ptr.is_null() {
                let _ = GlobalFree(Some(hglobal));
                return Err(Error::from_thread());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            let _ = GlobalUnlock(hglobal);
            Ok(hglobal)
        }
    }

    fn build_hdrop_bytes(paths: &[(PathBuf, bool)]) -> Vec<u8> {
        let mut wide: Vec<u16> = Vec::new();
        for (p, _) in paths {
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
        let mut buf = Vec::with_capacity(size_of::<DROPFILES>() + wide.len() * 2);
        // SAFETY: `DROPFILES` is POD `#[repr(C)]`.
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                (&header as *const DROPFILES).cast::<u8>(),
                size_of::<DROPFILES>(),
            )
        };
        buf.extend_from_slice(hdr_bytes);
        for u in wide {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf
    }

    #[derive(Clone)]
    struct RemoteVirtualItem {
        rel_win_path: String,
        remote_path: String,
        is_dir: bool,
        size: u64,
        mtime: Option<u64>,
    }

    struct CursorHit {
        target_side: PaneSide,
        pos: Point<Pixels>,
        folder_idx: Option<usize>,
    }

    #[implement(IDropSource)]
    struct FjordWinDropSource {
        hwnd: HWND,
        scale_factor: f32,
        target_spec: Option<NativeDropTargetSpec>,
        drag_payload: Mutex<Option<SftpDragPayload>>,
        in_own_window: AtomicBool,
        hovering_target: AtomicBool,
        last_hover_key: Mutex<Option<(PaneSide, Option<usize>)>>,
        event_tx: async_channel::Sender<NativeDragEvent>,
    }

    impl FjordWinDropSource {
        /// Returns `(in_own_window, Option<CursorHit>)`.
        fn cursor_state(&self) -> (bool, Option<CursorHit>) {
            unsafe {
                let mut screen_pt = POINT::default();
                if GetCursorPos(&mut screen_pt).is_err() {
                    return (false, None);
                }
                let hit_hwnd = WindowFromPoint(screen_pt);
                let in_own = hit_hwnd == self.hwnd || GetAncestor(hit_hwnd, GA_ROOT) == self.hwnd;
                if !in_own {
                    return (false, None);
                }
                let Some(spec) = self.target_spec.as_ref() else {
                    return (true, None);
                };
                let mut client_pt = screen_pt;
                if !ScreenToClient(self.hwnd, &mut client_pt).as_bool() {
                    return (true, None);
                }
                let pos = point(
                    px(client_pt.x as f32 / self.scale_factor),
                    px(client_pt.y as f32 / self.scale_factor),
                );
                if spec.pane_bounds.contains(&pos) {
                    let folder_idx = spec.folder_index_at(pos);
                    (
                        true,
                        Some(CursorHit {
                            target_side: spec.target_side,
                            pos,
                            folder_idx,
                        }),
                    )
                } else {
                    (true, None)
                }
            }
        }
    }

    #[allow(non_snake_case)]
    impl IDropSource_Impl for FjordWinDropSource_Impl {
        fn QueryContinueDrag(
            &self,
            fescapepressed: BOOL,
            grfkeystate: MODIFIERKEYS_FLAGS,
        ) -> HRESULT {
            let (in_own, target_hit) = self.cursor_state();
            self.in_own_window.store(in_own, Ordering::Release);
            self.hovering_target.store(target_hit.is_some(), Ordering::Release);

            if fescapepressed.as_bool() {
                if self.last_hover_key.lock().take().is_some() {
                    dispatch_win_hover(self.hwnd, None);
                }
                return DRAGDROP_S_CANCEL;
            }
            if (grfkeystate.0 & MK_LBUTTON) == 0 {
                if self.last_hover_key.lock().take().is_some() {
                    dispatch_win_hover(self.hwnd, None);
                }
                if let Some(hit) = target_hit
                    && let Some(spec) = &self.target_spec
                    && let Some(payload) = self.drag_payload.lock().take()
                {
                    let target_folder = spec.folder_name_at(hit.pos);
                    let _ = self.event_tx.try_send(NativeDragEvent::DropOnTarget {
                        target_side: hit.target_side,
                        target_folder,
                        payload: Box::new(payload),
                    });
                    return DRAGDROP_S_CANCEL;
                }
                if in_own {
                    // Dropped over the source pane or chrome inside Fjord: cancel cleanly so
                    // GPUI's window-level `IDropTarget` does not trigger a stray self-drop.
                    return DRAGDROP_S_CANCEL;
                }
                return DRAGDROP_S_DROP;
            }

            let next_key = target_hit
                .as_ref()
                .map(|hit| (hit.target_side, hit.folder_idx));
            let changed = {
                let mut prev = self.last_hover_key.lock();
                if *prev != next_key {
                    *prev = next_key;
                    true
                } else {
                    false
                }
            };
            if changed {
                dispatch_win_hover(
                    self.hwnd,
                    target_hit.map(|hit| (hit.target_side, hit.pos)),
                );
            }
            S_OK
        }

        fn GiveFeedback(&self, dweffect: DROPEFFECT) -> HRESULT {
            if self.hovering_target.load(Ordering::Acquire) {
                if (dweffect.0 & DROPEFFECT_COPY.0) != 0 {
                    return DRAGDROP_S_USEDEFAULTCURSORS;
                }
                unsafe {
                    if let Ok(cursor) = LoadCursorW(None, IDC_ARROW) {
                        SetCursor(Some(cursor));
                    }
                }
                return S_OK;
            }
            if self.in_own_window.load(Ordering::Acquire) {
                unsafe {
                    if let Ok(cursor) = LoadCursorW(None, IDC_NO) {
                        SetCursor(Some(cursor));
                    }
                }
                return S_OK;
            }
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    #[implement(IDataObject)]
    struct FjordLocalDataObject {
        paths: Vec<(PathBuf, bool)>,
    }

    #[allow(non_snake_case)]
    impl IDataObject_Impl for FjordLocalDataObject_Impl {
        fn GetData(&self, pformatetcin: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
            let fmt = unsafe { pformatetcin.as_ref().ok_or(Error::from(DV_E_FORMATETC))? };
            if fmt.cfFormat != CF_HDROP.0
                || (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0
                || fmt.dwAspect != DVASPECT_CONTENT.0
            {
                return Err(Error::from(DV_E_FORMATETC));
            }
            let hglobal = alloc_hglobal_bytes(&build_hdrop_bytes(&self.paths))?;
            Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hglobal },
                pUnkForRelease: ManuallyDrop::new(None),
            })
        }

        fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
            let Some(fmt) = (unsafe { pformatetc.as_ref() }) else {
                return DV_E_FORMATETC;
            };
            if fmt.cfFormat == CF_HDROP.0
                && (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0
                && fmt.dwAspect == DVASPECT_CONTENT.0
            {
                S_OK
            } else {
                DV_E_FORMATETC
            }
        }

        fn GetCanonicalFormatEtc(&self, _: *const FORMATETC, out: *mut FORMATETC) -> HRESULT {
            if let Some(o) = unsafe { out.as_mut() } {
                o.ptd = std::ptr::null_mut();
            }
            HRESULT(0x0004_0130) // DATA_S_SAMEFORMATETC
        }

        fn SetData(
            &self,
            _: *const FORMATETC,
            _: *const STGMEDIUM,
            _: BOOL,
        ) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn EnumFormatEtc(&self, dwdirection: u32) -> windows::core::Result<IEnumFORMATETC> {
            if dwdirection != DATADIR_GET.0 as u32 {
                return Err(Error::from(E_NOTIMPL));
            }
            let fmts = [FORMATETC {
                cfFormat: CF_HDROP.0,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            }];
            unsafe { SHCreateStdEnumFmtEtc(&fmts) }
        }

        fn DAdvise(
            &self,
            _: *const FORMATETC,
            _: u32,
            _: Ref<IAdviseSink>,
        ) -> windows::core::Result<u32> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn DUnadvise(&self, _: u32) -> windows::core::Result<()> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }
    }

    struct StreamInner {
        item: RemoteVirtualItem,
        session: SftpSession,
        worker_tx: async_channel::Sender<WorkerEvent>,
        file: Option<std::fs::File>,
        temp_path: Option<PathBuf>,
        size: u64,
    }

    impl Drop for StreamInner {
        fn drop(&mut self) {
            self.file = None;
            if let Some(p) = self.temp_path.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    impl StreamInner {
        fn ensure_downloaded(&mut self) -> Result<&mut std::fs::File, String> {
            if self.file.is_none() {
                let dir = native_menu::remote_preview_temp_dir()?;
                let tmp = dir.join(format!("win-drop-{}", Uuid::new_v4().simple()));
                let id = Uuid::new_v4();
                let cancel = Arc::new(AtomicBool::new(false));
                let _ = self.worker_tx.send_blocking(WorkerEvent::ExternalStarted {
                    id,
                    display_name: self.item.rel_win_path.clone(),
                    remote_path: self.item.remote_path.clone(),
                    local_path: tmp.clone(),
                    total: Some(self.item.size),
                    source_mtime: self.item.mtime,
                    cancel_flag: Arc::clone(&cancel),
                });
                let progress_tx = self.worker_tx.clone();
                match self.session.download_file_to_path_streaming(
                    self.item.remote_path.clone(),
                    tmp.clone(),
                    TransferConflictPolicy::Overwrite,
                    Some(self.item.size),
                    self.item.mtime,
                    Arc::clone(&cancel),
                    |progress| {
                        let _ = progress_tx.try_send(WorkerEvent::Progress { id, progress });
                    },
                ) {
                    Ok(outcome) => {
                        let _ = self
                            .worker_tx
                            .send_blocking(WorkerEvent::ExternalCompleted { id, outcome });
                    }
                    Err(error) => {
                        let cancelled = cancel.load(Ordering::Acquire)
                            || error.eq_ignore_ascii_case("Transfer cancelled");
                        let _ = self.worker_tx.send_blocking(WorkerEvent::ExternalFailed {
                            id,
                            error: error.clone(),
                            cancelled,
                        });
                        let _ = std::fs::remove_file(&tmp);
                        return Err(error);
                    }
                }
                let f = std::fs::File::open(&tmp)
                    .map_err(|e| format!("Failed to open downloaded temp file: {e}"))?;
                self.size = f.metadata().map(|m| m.len()).unwrap_or(self.item.size);
                self.temp_path = Some(tmp);
                self.file = Some(f);
            }
            Ok(self.file.as_mut().expect("file opened"))
        }
    }

    #[implement(IStream)]
    struct FjordRemoteFileStream(Mutex<StreamInner>);

    #[allow(non_snake_case)]
    impl ISequentialStream_Impl for FjordRemoteFileStream_Impl {
        fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
            if pv.is_null() {
                return HRESULT(0x8003_0009u32 as i32); // STG_E_INVALIDPOINTER
            }
            let mut inner = self.0.lock();
            let Ok(file) = inner.ensure_downloaded() else {
                if !pcbread.is_null() {
                    unsafe { *pcbread = 0 };
                }
                return HRESULT(0x8000_4005u32 as i32); // E_FAIL
            };
            let buf = unsafe { std::slice::from_raw_parts_mut(pv.cast::<u8>(), cb as usize) };
            match file.read(buf) {
                Ok(n) => {
                    if !pcbread.is_null() {
                        unsafe { *pcbread = n as u32 };
                    }
                    if n < cb as usize { S_FALSE } else { S_OK }
                }
                Err(_) => {
                    if !pcbread.is_null() {
                        unsafe { *pcbread = 0 };
                    }
                    HRESULT(0x8000_4005u32 as i32)
                }
            }
        }

        fn Write(&self, _: *const c_void, _: u32, _: *mut u32) -> HRESULT {
            E_NOTIMPL
        }
    }

    #[allow(non_snake_case)]
    impl IStream_Impl for FjordRemoteFileStream_Impl {
        fn Seek(
            &self,
            dlibmove: i64,
            dworigin: STREAM_SEEK,
            plibnewposition: *mut u64,
        ) -> windows::core::Result<()> {
            let mut inner = self.0.lock();
            let file = inner
                .ensure_downloaded()
                .map_err(|_| Error::from(HRESULT(0x8000_4005u32 as i32)))?;
            let seek_from = if dworigin == STREAM_SEEK_SET {
                SeekFrom::Start(dlibmove.max(0) as u64)
            } else if dworigin == STREAM_SEEK_CUR {
                SeekFrom::Current(dlibmove)
            } else if dworigin == STREAM_SEEK_END {
                SeekFrom::End(dlibmove)
            } else {
                return Err(Error::from(HRESULT(0x8003_0001u32 as i32)));
            };
            let pos = file
                .seek(seek_from)
                .map_err(|_| Error::from(HRESULT(0x8000_4005u32 as i32)))?;
            if !plibnewposition.is_null() {
                unsafe { *plibnewposition = pos };
            }
            Ok(())
        }

        fn SetSize(&self, _: u64) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn CopyTo(
            &self,
            _: Ref<IStream>,
            _: u64,
            _: *mut u64,
            _: *mut u64,
        ) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn Commit(&self, _: &STGC) -> windows::core::Result<()> {
            Ok(())
        }

        fn Revert(&self) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn LockRegion(&self, _: u64, _: u64, _: &LOCKTYPE) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn UnlockRegion(&self, _: u64, _: u64, _: u32) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn Stat(&self, pstatstg: *mut STATSTG, _: &STATFLAG) -> windows::core::Result<()> {
            if let Some(st) = unsafe { pstatstg.as_mut() } {
                let inner = self.0.lock();
                *st = STATSTG {
                    r#type: STGTY_STREAM.0 as u32,
                    cbSize: inner.size,
                    ..Default::default()
                };
            }
            Ok(())
        }

        fn Clone(&self) -> windows::core::Result<IStream> {
            Err(Error::from(E_NOTIMPL))
        }
    }

    #[implement(IDataObject)]
    struct FjordRemoteDataObject {
        cf_file_descriptor: u16,
        cf_file_contents: u16,
        remote_base: String,
        entries: Vec<SftpEntry>,
        session: SftpSession,
        worker_tx: async_channel::Sender<WorkerEvent>,
        expanded: Mutex<Option<Vec<RemoteVirtualItem>>>,
    }

    impl FjordRemoteDataObject {
        fn resolve_items(&self) -> Vec<RemoteVirtualItem> {
            let mut guard = self.expanded.lock();
            if let Some(existing) = guard.as_ref() {
                return existing.clone();
            }
            let mut items = Vec::new();
            for entry in &self.entries {
                if entry.is_symlink {
                    continue;
                }
                let Ok(safe_name) = sanitize_download_name(&entry.name) else {
                    continue;
                };
                let remote_path = join_remote_path(&self.remote_base, &entry.name);
                if !entry.is_dir {
                    items.push(RemoteVirtualItem {
                        rel_win_path: safe_name,
                        remote_path,
                        is_dir: false,
                        size: entry.size,
                        mtime: entry.mtime,
                    });
                } else {
                    items.push(RemoteVirtualItem {
                        rel_win_path: safe_name.clone(),
                        remote_path: remote_path.clone(),
                        is_dir: true,
                        size: 0,
                        mtime: entry.mtime,
                    });
                    let cancel = Arc::new(AtomicBool::new(false));
                    let _ = self.session.walk_remote_tree_streaming(
                        remote_path,
                        cancel,
                        |_dir, batch| {
                            for node in batch {
                                let mut rel = safe_name.clone();
                                for seg in &node.rel_components {
                                    rel.push('\\');
                                    rel.push_str(seg);
                                }
                                items.push(RemoteVirtualItem {
                                    rel_win_path: rel,
                                    remote_path: node.remote_path,
                                    is_dir: node.is_dir,
                                    size: node.size,
                                    mtime: node.mtime,
                                });
                            }
                            true
                        },
                    );
                }
            }
            *guard = Some(items.clone());
            items
        }
    }

    #[allow(non_snake_case)]
    impl IDataObject_Impl for FjordRemoteDataObject_Impl {
        fn GetData(&self, pformatetcin: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
            let fmt = unsafe { pformatetcin.as_ref().ok_or(Error::from(DV_E_FORMATETC))? };
            if fmt.dwAspect != DVASPECT_CONTENT.0 {
                return Err(Error::from(DV_E_FORMATETC));
            }
            if fmt.cfFormat == self.cf_file_descriptor
                && (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0
            {
                let items = self.resolve_items();
                let count = items.len();
                let header_size = size_of::<u32>();
                let total_bytes = header_size + count * size_of::<FILEDESCRIPTORW>();
                let mut buf = vec![0u8; total_bytes.max(size_of::<FILEGROUPDESCRIPTORW>())];
                buf[0..4].copy_from_slice(&(count as u32).to_le_bytes());
                let flags = (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_PROGRESSUI.0 | FD_WRITESTIME.0)
                    as u32;
                for (idx, item) in items.iter().enumerate() {
                    let wide: Vec<u16> = item.rel_win_path.encode_utf16().take(259).collect();
                    let mut c_file_name = [0u16; 260];
                    c_file_name[..wide.len()].copy_from_slice(&wide);
                    let desc = FILEDESCRIPTORW {
                        dwFlags: flags,
                        dwFileAttributes: if item.is_dir {
                            FILE_ATTRIBUTE_DIRECTORY.0
                        } else {
                            FILE_ATTRIBUTE_NORMAL.0
                        },
                        nFileSizeHigh: (item.size >> 32) as u32,
                        nFileSizeLow: (item.size & 0xffff_ffff) as u32,
                        ftLastWriteTime: unix_secs_to_filetime(item.mtime),
                        cFileName: c_file_name,
                        ..Default::default()
                    };
                    let offset = header_size + idx * size_of::<FILEDESCRIPTORW>();
                    // SAFETY: `FILEDESCRIPTORW` is POD `#[repr(C)]`.
                    let raw = unsafe {
                        std::slice::from_raw_parts(
                            (&desc as *const FILEDESCRIPTORW).cast::<u8>(),
                            size_of::<FILEDESCRIPTORW>(),
                        )
                    };
                    buf[offset..offset + size_of::<FILEDESCRIPTORW>()].copy_from_slice(raw);
                }
                let hglobal = alloc_hglobal_bytes(&buf)?;
                return Ok(STGMEDIUM {
                    tymed: TYMED_HGLOBAL.0 as u32,
                    u: STGMEDIUM_0 { hGlobal: hglobal },
                    pUnkForRelease: ManuallyDrop::new(None),
                });
            }
            if fmt.cfFormat == self.cf_file_contents
                && (fmt.tymed & (TYMED_ISTREAM.0 as u32)) != 0
                && fmt.lindex >= 0
            {
                let items = self.resolve_items();
                let item = items
                    .get(fmt.lindex as usize)
                    .cloned()
                    .ok_or(Error::from(DV_E_FORMATETC))?;
                let stream: IStream = FjordRemoteFileStream(Mutex::new(StreamInner {
                    size: item.size,
                    item,
                    session: self.session.clone_for_worker(),
                    worker_tx: self.worker_tx.clone(),
                    file: None,
                    temp_path: None,
                }))
                .into();
                return Ok(STGMEDIUM {
                    tymed: TYMED_ISTREAM.0 as u32,
                    u: STGMEDIUM_0 {
                        pstm: ManuallyDrop::new(Some(stream)),
                    },
                    pUnkForRelease: ManuallyDrop::new(None),
                });
            }
            Err(Error::from(DV_E_FORMATETC))
        }

        fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
            let Some(fmt) = (unsafe { pformatetc.as_ref() }) else {
                return DV_E_FORMATETC;
            };
            if fmt.dwAspect != DVASPECT_CONTENT.0 {
                return DV_E_FORMATETC;
            }
            if fmt.cfFormat == self.cf_file_descriptor
                && (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0
            {
                return S_OK;
            }
            if fmt.cfFormat == self.cf_file_contents
                && (fmt.tymed & (TYMED_ISTREAM.0 as u32)) != 0
            {
                return S_OK;
            }
            DV_E_FORMATETC
        }

        fn GetCanonicalFormatEtc(&self, _: *const FORMATETC, out: *mut FORMATETC) -> HRESULT {
            if let Some(o) = unsafe { out.as_mut() } {
                o.ptd = std::ptr::null_mut();
            }
            HRESULT(0x0004_0130)
        }

        fn SetData(
            &self,
            _: *const FORMATETC,
            _: *const STGMEDIUM,
            _: BOOL,
        ) -> windows::core::Result<()> {
            Err(Error::from(E_NOTIMPL))
        }

        fn EnumFormatEtc(&self, dwdirection: u32) -> windows::core::Result<IEnumFORMATETC> {
            if dwdirection != DATADIR_GET.0 as u32 {
                return Err(Error::from(E_NOTIMPL));
            }
            let fmts = [
                FORMATETC {
                    cfFormat: self.cf_file_descriptor,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL.0 as u32,
                },
                FORMATETC {
                    cfFormat: self.cf_file_contents,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_ISTREAM.0 as u32,
                },
            ];
            unsafe { SHCreateStdEnumFmtEtc(&fmts) }
        }

        fn DAdvise(
            &self,
            _: *const FORMATETC,
            _: u32,
            _: Ref<IAdviseSink>,
        ) -> windows::core::Result<u32> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn DUnadvise(&self, _: u32) -> windows::core::Result<()> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
            Err(Error::from(OLE_E_ADVISENOTSUPPORTED))
        }
    }

    let (event_tx, event_rx) = async_channel::unbounded::<NativeDragEvent>();
    let tx_done = event_tx.clone();
    cx.foreground_executor()
        .spawn(async move {
            ACTIVE_WIN_DRAG_HOVER.with(|slot| {
                *slot.borrow_mut() = on_hover;
            });
            unsafe {
                let ole_hr = OleInitialize(None);
                let hwnd = HWND(hwnd_raw as *mut c_void);
                let drop_source: IDropSource = FjordWinDropSource {
                    hwnd,
                    scale_factor,
                    target_spec,
                    drag_payload: Mutex::new(Some(payload.clone())),
                    in_own_window: AtomicBool::new(true),
                    hovering_target: AtomicBool::new(false),
                    last_hover_key: Mutex::new(None),
                    event_tx,
                }
                .into();

                let data_obj: IDataObject = match payload.items {
                    SftpDragItems::Local { paths } => FjordLocalDataObject { paths }.into(),
                    SftpDragItems::Remote {
                        remote_base,
                        entries,
                        session,
                        worker_tx,
                        ..
                    } => {
                        let cf_fd = RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) as u16;
                        let cf_fc = RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16;
                        FjordRemoteDataObject {
                            cf_file_descriptor: cf_fd,
                            cf_file_contents: cf_fc,
                            remote_base,
                            entries,
                            session,
                            worker_tx,
                            expanded: Mutex::new(None),
                        }
                        .into()
                    }
                };

                let mut effect = DROPEFFECT_NONE;
                let _ = DoDragDrop(&data_obj, &drop_source, DROPEFFECT_COPY, &mut effect);
                if ole_hr.is_ok() {
                    OleUninitialize();
                }
            }
            ACTIVE_WIN_DRAG_HOVER.with(|slot| {
                slot.borrow_mut().take();
            });
            let _ = tx_done.try_send(NativeDragEvent::Ended);
        })
        .detach();

    Some(event_rx)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(super) fn start_native_drag(
    _window: &Window,
    _payload: SftpDragPayload,
    _target_spec: Option<NativeDropTargetSpec>,
    _on_hover: Option<NativeHoverCallback>,
    _cx: &App,
) -> Option<async_channel::Receiver<NativeDragEvent>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_local_payload(name: &str, path: &str, is_dir: bool) -> SftpDragPayload {
        SftpDragPayload {
            source_side: PaneSide::Local,
            items: SftpDragItems::Local {
                paths: vec![(PathBuf::from(path), is_dir)],
            },
            primary_label: name.to_string(),
            primary_is_dir: is_dir,
            count: 1,
            theme: Theme::default(),
            ui_font_family: SharedString::from(".SystemUIFont"),
        }
    }

    #[test]
    fn drag_handle_freezes_candidate_snapshot_against_later_mutations() {
        let slot = Rc::new(RefCell::new(Some(sample_local_payload(
            "report.xlsx",
            "/tmp/report.xlsx",
            false,
        ))));
        let handle = SftpDragHandle::new(PaneSide::Local, Rc::clone(&slot));

        let frozen = handle.freeze_from_candidate().expect("candidate frozen");
        assert_eq!(frozen.primary_label, "report.xlsx");

        // Clearing or replacing the live candidate slot must not alter the active frozen drag.
        *slot.borrow_mut() = Some(sample_local_payload("other.csv", "/tmp/other.csv", false));
        let active = handle.payload().expect("frozen payload remains intact");
        assert_eq!(active.primary_label, "report.xlsx");
    }

    #[test]
    fn local_drag_payload_converts_to_external_file_drag_paths() {
        let payload = SftpDragPayload {
            source_side: PaneSide::Local,
            items: SftpDragItems::Local {
                paths: vec![
                    (PathBuf::from("/tmp/a.xlsx"), false),
                    (PathBuf::from("/tmp/folder"), true),
                ],
            },
            primary_label: "a.xlsx".to_string(),
            primary_is_dir: false,
            count: 2,
            theme: Theme::default(),
            ui_font_family: SharedString::from(".SystemUIFont"),
        };

        let ext = payload
            .to_local_external_payload()
            .expect("local drag produces external file drag payload");
        let gpui::ExternalDragPayload::Files(files) = ext;
        assert_eq!(
            files.entries(),
            &[
                (PathBuf::from("/tmp/a.xlsx"), false),
                (PathBuf::from("/tmp/folder"), true),
            ]
        );
    }

    #[test]
    fn native_drag_threshold_distinguishes_jitter_from_drag() {
        let start = point(px(100.0), px(100.0));
        assert!(!exceeded_drag_threshold(start, point(px(103.0), px(103.0))));
        assert!(exceeded_drag_threshold(start, point(px(105.0), px(100.0))));
        assert!(exceeded_drag_threshold(start, point(px(104.0), px(104.0))));
    }

    #[test]
    fn native_drop_target_spec_resolves_specific_folder_and_pill_labels() {
        let spec = NativeDropTargetSpec {
            target_side: PaneSide::Remote,
            pane_bounds: Bounds::new(point(px(10.0), px(50.0)), size(px(400.0), px(500.0))),
            current_dir_display: "www".to_string(),
            folder_rows: vec![
                TargetFolderHitbox {
                    bounds: Bounds::new(point(px(16.0), px(120.0)), size(px(388.0), px(28.0))),
                    raw_name: "uploads".to_string(),
                    display_name: "uploads".to_string(),
                },
                TargetFolderHitbox {
                    bounds: Bounds::new(point(px(16.0), px(152.0)), size(px(388.0), px(28.0))),
                    raw_name: "assets".to_string(),
                    display_name: "assets".to_string(),
                },
            ],
            accent_rgba: [0.2, 0.5, 0.9, 1.0],
            accent_fg_rgba: [1.0, 1.0, 1.0, 1.0],
        };

        // Inside second folder row
        let on_assets = point(px(80.0), px(160.0));
        assert_eq!(spec.folder_index_at(on_assets), Some(1));
        assert_eq!(spec.folder_name_at(on_assets).as_deref(), Some("assets"));
        assert_eq!(spec.pill_label(Some(1), 1), "↑ Upload 1 item to assets");
        assert_eq!(spec.pill_label(Some(1), 3), "↑ Upload 3 items to assets");

        // In empty pane space below folder rows
        let in_empty = point(px(80.0), px(300.0));
        assert_eq!(spec.folder_index_at(in_empty), None);
        assert_eq!(spec.folder_name_at(in_empty), None);
        assert_eq!(spec.pill_label(None, 2), "↑ Upload 2 items to www");

        // Download direction label
        let local_spec = NativeDropTargetSpec {
            target_side: PaneSide::Local,
            current_dir_display: "Downloads".to_string(),
            ..spec
        };
        assert_eq!(
            local_spec.pill_label(Some(0), 1),
            "↓ Download 1 item to uploads"
        );
        assert_eq!(
            local_spec.pill_label(None, 4),
            "↓ Download 4 items to Downloads"
        );
    }
}
