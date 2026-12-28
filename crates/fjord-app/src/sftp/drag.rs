//! Drag-and-drop payload types, floating GPUI drag preview badge, and macOS native
//! `NSFilePromiseProvider` drag session support for dragging remote SFTP files/folders
//! directly from Fjord to Finder, Desktop, or other applications.

use super::*;

#[derive(Clone)]
pub(super) enum SftpDragItems {
    Remote {
        remote_base: String,
        entries: Vec<SftpEntry>,
        session: SftpSession,
        max_concurrent: usize,
        worker_tx: async_channel::Sender<WorkerEvent>,
    },
    Local {
        paths: Vec<(PathBuf, bool)>,
    },
}

#[derive(Clone)]
pub(super) struct SftpDragPayload {
    pub(super) source_side: PaneSide,
    pub(super) items: SftpDragItems,
    pub(super) primary_label: String,
    pub(super) primary_is_dir: bool,
    pub(super) count: usize,
    pub(super) theme: Theme,
    pub(super) ui_font_family: SharedString,
}

impl SftpDragPayload {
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

/// Drag value passed through GPUI's `on_drag` / `on_drop` / `on_drag_move`.
///
/// The candidate slot is written by `SftpFileListView` on left mouse down and frozen into
/// `frozen` the instant the drag crosses GPUI's drag threshold, ensuring the dragged item
/// set remains immutable for the lifetime of the gesture even if the list refreshes or scrolls.
#[derive(Clone)]
pub(super) struct SftpDragHandle {
    pub(super) source_side: PaneSide,
    candidate_slot: Rc<RefCell<Option<SftpDragPayload>>>,
    frozen: Rc<RefCell<Option<SftpDragPayload>>>,
}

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

/// Visual floating badge rendered under the cursor while dragging files inside Fjord.
pub(super) struct SftpDragPreview {
    label: String,
    count: usize,
    is_dir: bool,
    source_side: PaneSide,
    /// Offset of the drag start point relative to the list container's origin. GPUI paints
    /// `active_drag` at `mouse_position - cursor_offset`, so shifting our pill by
    /// `cursor_offset - (14, 14)` anchors it directly under the pointer regardless of which
    /// row in the virtualized list was grabbed.
    cursor_offset: Point<Pixels>,
    theme: Theme,
    ui_font_family: SharedString,
}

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

/// Start a native macOS `NSFilePromiseProvider` drag session so remote SFTP files and folders can
/// be dragged straight out of Fjord onto Finder, Desktop, or any macOS app that accepts file
/// promises. Returns `true` if AppKit accepted the drag session.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn start_remote_file_promise_drag(
    window: &Window,
    remote_base: &str,
    entries: &[SftpEntry],
    session: &SftpSession,
    max_concurrent: usize,
    worker_tx: &async_channel::Sender<WorkerEvent>,
) -> bool {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ptr::{self, NonNull};

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, ProtocolObject};
    use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, Message, define_class};
    use objc2_app_kit::{
        NSApplication, NSDragOperation, NSDraggingContext, NSDraggingImageComponent,
        NSDraggingImageComponentIconKey, NSDraggingItem, NSDraggingSession, NSDraggingSource,
        NSEvent, NSEventModifierFlags, NSEventType, NSFilePromiseProvider,
        NSFilePromiseProviderDelegate, NSPasteboardWriting, NSView, NSWorkspace,
    };
    use objc2_foundation::{
        NSArray, NSDictionary, NSError, NSLocalizedDescriptionKey, NSObject, NSObjectProtocol,
        NSOperationQueue, NSPoint, NSRect, NSSize, NSString, NSURL,
    };
    use objc2_uniform_type_identifiers::{UTType, UTTypeData, UTTypeFolder};
    use parking_lot::Mutex;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    if entries.is_empty() {
        return false;
    }

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return false;
    };
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return false;
    };

    // SAFETY: `gpui_platform_macos` returns a live `NSView` pointer on the main AppKit thread.
    let view_ptr = appkit.ns_view.as_ptr().cast::<NSView>();
    let Some(ns_view) = (unsafe { Retained::retain(view_ptr) }) else {
        return false;
    };
    let Some(ns_window) = ns_view.window() else {
        return false;
    };

    // Prefer AppKit's live `currentEvent` when it is a left-mouse drag/down event; otherwise
    // synthesize a `LeftMouseDragged` event at the current window mouse position so drags
    // promoted during a synthetic drag tick still initiate cleanly.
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
            let Some(synth) = NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
                NSEventType::LeftMouseDragged,
                loc,
                NSEventModifierFlags::empty(),
                0.0,
                ns_window.windowNumber(),
                None,
                0,
                1,
                1.0,
            ) else {
                return false;
            };
            synth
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
            // Streaming recursive folder drop into the exact directory URL Finder allocated,
            // so files begin downloading immediately as each subdirectory is read.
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
                    Some(ns_path) => fulfill_promise_item(self.ivars(), PathBuf::from(ns_path.to_string())),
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

    thread_local! {
        static ACTIVE_DRAG_SOURCES: RefCell<HashMap<usize, Retained<FjordRemoteDragSource>>> =
            RefCell::new(HashMap::new());
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "FjordRemoteDragSource"]
        #[ivars = ()]
        struct FjordRemoteDragSource;

        unsafe impl NSObjectProtocol for FjordRemoteDragSource {}

        unsafe impl NSDraggingSource for FjordRemoteDragSource {
            #[unsafe(method(draggingSession:sourceOperationMaskForDraggingContext:))]
            fn dragging_session_source_operation_mask_for_dragging_context(
                &self,
                _session: &NSDraggingSession,
                context: NSDraggingContext,
            ) -> NSDragOperation {
                match context {
                    NSDraggingContext::OutsideApplication => NSDragOperation::Copy,
                    NSDraggingContext::WithinApplication => NSDragOperation::None,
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
                let key = self as *const Self as usize;
                ACTIVE_DRAG_SOURCES.with(|map| {
                    map.borrow_mut().remove(&key);
                });
            }
        }
    );

    impl FjordRemoteDragSource {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(());
            // SAFETY: `NSObject::init` initializes the newly allocated dragging source.
            unsafe { objc2::msg_send![super(this), init] }
        }
    }

    let op_queue = NSOperationQueue::new();
    op_queue.setMaxConcurrentOperationCount(max_concurrent.clamp(1, MAX_WORKER_POOL_CAP) as isize);
    let session_pool = Arc::new(SessionPool::new(session.clone_for_worker()));

    let location = ns_view.convertPoint_fromView(drag_event.locationInWindow(), None);
    let base_frame = NSRect::new(
        NSPoint::new(location.x - 16.0, location.y - 16.0),
        NSSize::new(32.0, 32.0),
    );

    let mut dragging_items: Vec<Retained<NSDraggingItem>> = Vec::with_capacity(entries.len());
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
        // Keep `delegate` strongly retained by `provider.userInfo` because `provider.delegate` is
        // weak. `delegate` holds no reference back to `provider`, so there is no retain cycle and
        // `delegate` lives until AppKit/Finder finishes fulfilling or cancelling the promise.
        // SAFETY: `delegate` is a valid Objective-C object.
        unsafe {
            let delegate_obj: &AnyObject =
                &*(Retained::as_ptr(&delegate) as *const AnyObject);
            provider.setUserInfo(Some(delegate_obj));
        }

        let writer_proto: &ProtocolObject<dyn NSPasteboardWriting> =
            ProtocolObject::from_ref(&*provider);
        let item = NSDraggingItem::initWithPasteboardWriter(NSDraggingItem::alloc(), writer_proto);
        item.setDraggingFrame(base_frame);

        let is_dir = entry.is_dir;
        let icon_ext = extension;
        let image_provider = RcBlock::new(move || {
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
            component.setFrame(NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(32.0, 32.0)));
            let components = NSArray::from_retained_slice(&[component]);
            // SAFETY: `autorelease_return` returns a non-null autoreleased `NSArray*`.
            unsafe { NonNull::new_unchecked(Retained::autorelease_return(components)) }
        });
        // SAFETY: `image_provider` returns a valid autoreleased `NSArray<NSDraggingImageComponent>`.
        unsafe {
            item.setImageComponentsProvider(Some(&image_provider));
        }

        dragging_items.push(item);
    }

    if dragging_items.is_empty() {
        return false;
    }

    let items_array = NSArray::from_retained_slice(&dragging_items);
    let source = FjordRemoteDragSource::new(mtm);
    let source_key = Retained::as_ptr(&source) as usize;
    let source_proto: &ProtocolObject<dyn NSDraggingSource> = ProtocolObject::from_ref(&*source);
    ACTIVE_DRAG_SOURCES.with(|map| {
        map.borrow_mut().insert(source_key, source.clone());
    });

    let _session =
        ns_view.beginDraggingSessionWithItems_event_source(&items_array, &drag_event, source_proto);
    true
}

#[cfg(not(target_os = "macos"))]
pub(super) fn start_remote_file_promise_drag(
    _window: &Window,
    _remote_base: &str,
    _entries: &[SftpEntry],
    _session: &SftpSession,
    _max_concurrent: usize,
    _worker_tx: &async_channel::Sender<WorkerEvent>,
) -> bool {
    false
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
}
