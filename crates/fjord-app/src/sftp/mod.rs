//! Standalone dual-pane SFTP browser tab with transfer queue, activity log,
//! conflict/resume handling, recursive transfers, chmod permissions, and context menus.

mod dialogs;
mod dock;
mod drag;
mod file_list;
mod helpers;
mod menus;
mod pane;
mod queue;

use drag::*;
use file_list::SftpFileListView;
use helpers::*;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjord_ssh::sftp::{
    SMALL_FILE_BATCH_MAX_BYTES, SMALL_FILE_BATCH_MAX_ITEMS, SftpEntry, SftpSession,
    SmallDownloadRequest, SmallUploadRequest, TransferConflictPolicy, TransferOutcome,
    TransferProgress, format_bytes, format_unix_mode, join_remote_path, parent_remote_path,
    sanitize_download_name, validate_remote_entry_name,
};
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use fjord_vault::SftpViewPrefs;
use gpui::{
    AnyElement, App, Bounds, ClipboardItem, ContentMask, Context, DispatchPhase, Entity,
    EventEmitter, ExternalPaths, FocusHandle, Focusable, Font, FontWeight, Hsla, KeyDownEvent,
    MouseButton, MouseMoveEvent, MouseUpEvent, Pixels, Point, ScrollEvent, ShapedLine,
    SharedString, StyleRefinement, Task, TextAlign, TextRun, UniformListScrollHandle, WeakEntity,
    Window, anchored, canvas, div, fill, point, prelude::*, px, rgb, rgba, size, uniform_list,
};
use uuid::Uuid;

use crate::actions::Copy;
use crate::native_menu::{self, NativeMenuItem};
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

const MAX_WORKER_POOL_CAP: usize = 8;
const MAX_ACTIVITY_LOG_ENTRIES: usize = 2_000;
const MAX_LOCAL_WALK_ENTRIES: usize = 50_000;
const MAX_LOCAL_WALK_DEPTH: usize = 32;
const UI_EVENT_COALESCE_INTERVAL: Duration = Duration::from_millis(33);
const AUTO_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const STATE_EMIT_INTERVAL: Duration = Duration::from_millis(150);
const BATCH_LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const BATCH_LOG_THRESHOLD: usize = 8;
const STATUS_BAR_THROTTLE: Duration = Duration::from_millis(350);
const TYPE_AHEAD_TIMEOUT: Duration = Duration::from_millis(850);

/// Events emitted by `SftpBrowserView` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum SftpViewEvent {
    /// Emitted when transfer activity or connection state changes (so the tab badge updates).
    StateChanged,
    /// Emitted when the user toggles SFTP columns, sorting mode, or date format so `config.json` persists it.
    PrefsChanged(SftpViewPrefs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaneSide {
    Remote,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Name,
    Size,
    Modified,
    Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionStatus {
    Connecting,
    Connected,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DockTab {
    Queue,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusBarPhase {
    Idle,
    Connecting,
    Listing,
    Paused,
    Scanning,
    Transferring,
}

struct CachedStatusSnapshot {
    phase: StatusBarPhase,
    text: String,
    updated_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
struct ActivityLogEntry {
    seq: u64,
    timestamp: String,
    level: LogLevel,
    message: String,
}

impl ActivityLogEntry {
    fn full_line(&self) -> String {
        format!("{}  {}", self.timestamp, self.message)
    }

    fn timestamp_prefix_len(&self) -> usize {
        self.timestamp.len() + 2
    }
}

/// Stable position inside the Activity Log, anchored by monotonic entry sequence number
/// so incoming log lines never shift an existing user text selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogTextPos {
    seq: u64,
    byte_idx: usize,
}

impl LogTextPos {
    /// Visual display order: newest (highest `seq`) is at the top, then left-to-right by byte index.
    fn cmp_visual(&self, other: &Self) -> std::cmp::Ordering {
        other
            .seq
            .cmp(&self.seq)
            .then_with(|| self.byte_idx.cmp(&other.byte_idx))
    }
}

struct LogRowLayout {
    seq: u64,
    bounds: Bounds<Pixels>,
    shaped: ShapedLine,
}

#[derive(Default)]
struct LogLayoutCache {
    frame_gen: u64,
    rows: Vec<LogRowLayout>,
}

#[derive(Debug, Clone)]
struct LocalEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    is_symlink: bool,
    size: u64,
    permissions: u32,
    mtime: Option<u64>,
}

impl LocalEntry {
    fn display_name(&self) -> String {
        sanitize_terminal_text(&self.name)
    }

    fn formatted_size(&self) -> String {
        if self.is_dir {
            "—".to_string()
        } else {
            format_bytes(self.size)
        }
    }

    fn formatted_permissions(&self) -> String {
        format_unix_mode(self.permissions)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransferStatus {
    Queued,
    Running,
    AwaitingConflict,
    Completed,
    Skipped,
    Failed(String),
    Cancelled,
}

#[derive(Debug, Clone)]
struct WatchedRemoteEdit {
    local_path: PathBuf,
    remote_path: String,
    display_name: String,
    last_seen_sig: Option<(std::time::SystemTime, u64)>,
    auto_upload: bool,
    pending_upload: bool,
}

#[derive(Debug, Clone)]
struct ConflictInfo {
    item_id: Uuid,
    direction: TransferDirection,
    file_name: String,
    source_size: Option<u64>,
    dest_size: Option<u64>,
    source_mtime: Option<u64>,
    dest_mtime: Option<u64>,
    can_resume: bool,
}

#[derive(Debug, Clone)]
struct TransferItem {
    id: Uuid,
    direction: TransferDirection,
    local_path: PathBuf,
    remote_path: String,
    display_name: String,
    status: TransferStatus,
    transferred: u64,
    total: Option<u64>,
    source_mtime: Option<u64>,
    speed_bps: f64,
    cancel_flag: Arc<AtomicBool>,
    conflict_override: Option<TransferConflictPolicy>,
    detail: Option<String>,
}

impl TransferItem {
    fn progress_ratio(&self) -> f32 {
        match (&self.status, self.total) {
            (TransferStatus::Completed, _) => 1.0,
            (_, Some(0)) => 1.0,
            (_, Some(total)) => (self.transferred as f64 / total as f64).clamp(0.0, 1.0) as f32,
            _ => 0.0,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct QueueCounts {
    queued: usize,
    running: usize,
    awaiting: usize,
    completed: usize,
    skipped: usize,
    failed: usize,
    cancelled: usize,
}

impl QueueCounts {
    fn active(&self) -> usize {
        self.queued + self.running + self.awaiting
    }

    fn done(&self) -> usize {
        self.completed + self.skipped + self.cancelled
    }

    fn inc(&mut self, status: &TransferStatus) {
        match status {
            TransferStatus::Queued => self.queued += 1,
            TransferStatus::Running => self.running += 1,
            TransferStatus::AwaitingConflict => self.awaiting += 1,
            TransferStatus::Completed => self.completed += 1,
            TransferStatus::Skipped => self.skipped += 1,
            TransferStatus::Failed(_) => self.failed += 1,
            TransferStatus::Cancelled => self.cancelled += 1,
        }
    }

    fn dec(&mut self, status: &TransferStatus) {
        match status {
            TransferStatus::Queued => self.queued = self.queued.saturating_sub(1),
            TransferStatus::Running => self.running = self.running.saturating_sub(1),
            TransferStatus::AwaitingConflict => self.awaiting = self.awaiting.saturating_sub(1),
            TransferStatus::Completed => self.completed = self.completed.saturating_sub(1),
            TransferStatus::Skipped => self.skipped = self.skipped.saturating_sub(1),
            TransferStatus::Failed(_) => self.failed = self.failed.saturating_sub(1),
            TransferStatus::Cancelled => self.cancelled = self.cancelled.saturating_sub(1),
        }
    }
}

#[derive(Debug, Clone)]
struct BatchLogSummary {
    started_at: Instant,
    uploads: usize,
    downloads: usize,
    bytes: u64,
    skipped: usize,
    total_uploads: usize,
    total_downloads: usize,
    total_bytes: u64,
    total_skipped: usize,
    active_elapsed_ms: u64,
    last_flushed: Instant,
}

impl BatchLogSummary {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            uploads: 0,
            downloads: 0,
            bytes: 0,
            skipped: 0,
            total_uploads: 0,
            total_downloads: 0,
            total_bytes: 0,
            total_skipped: 0,
            active_elapsed_ms: 0,
            last_flushed: now,
        }
    }

    fn wall_speed_bps(&self) -> f64 {
        let secs = self.started_at.elapsed().as_secs_f64();
        if secs > 0.1 && self.total_bytes > 0 {
            self.total_bytes as f64 / secs
        } else {
            0.0
        }
    }

    fn record_transfer(&mut self, direction: TransferDirection, bytes: u64, elapsed_ms: u64) {
        match direction {
            TransferDirection::Upload => {
                self.uploads += 1;
                self.total_uploads += 1;
            }
            TransferDirection::Download => {
                self.downloads += 1;
                self.total_downloads += 1;
            }
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.active_elapsed_ms = self.active_elapsed_ms.saturating_add(elapsed_ms);
    }

    fn record_skip(&mut self) {
        self.skipped += 1;
        self.total_skipped += 1;
    }

    fn pending_events(&self) -> usize {
        self.uploads + self.downloads + self.skipped
    }

    fn format_progress_line(&mut self) -> Option<String> {
        let count = self.uploads + self.downloads;
        if count == 0 && self.skipped == 0 {
            return None;
        }
        let elapsed = self.last_flushed.elapsed().as_secs_f64().max(0.05);
        let rate = (count as f64 / elapsed).round() as usize;
        let mut parts = Vec::new();
        if self.uploads > 0 {
            parts.push(format!("{} uploaded", self.uploads));
        }
        if self.downloads > 0 {
            parts.push(format!("{} downloaded", self.downloads));
        }
        if self.skipped > 0 {
            parts.push(format!("{} skipped", self.skipped));
        }
        let line = format!(
            "Batch progress: {} ({}, ~{} files/s)",
            parts.join(", "),
            format_bytes(self.bytes),
            rate
        );
        self.uploads = 0;
        self.downloads = 0;
        self.bytes = 0;
        self.skipped = 0;
        self.last_flushed = Instant::now();
        Some(line)
    }

    fn format_final_line(&self) -> Option<String> {
        let count = self.total_uploads + self.total_downloads;
        if count == 0 && self.total_skipped == 0 {
            return None;
        }
        let elapsed = (self.active_elapsed_ms as f64 / 1000.0).max(0.05);
        let rate = (count as f64 / elapsed).round() as usize;
        let mut parts = Vec::new();
        if self.total_uploads > 0 {
            parts.push(format!("{} uploaded", self.total_uploads));
        }
        if self.total_downloads > 0 {
            parts.push(format!("{} downloaded", self.total_downloads));
        }
        if self.total_skipped > 0 {
            parts.push(format!("{} skipped", self.total_skipped));
        }
        Some(format!(
            "Batch complete: {} ({} in {:.1}s, ~{} files/s)",
            parts.join(", "),
            format_bytes(self.total_bytes),
            elapsed,
            rate
        ))
    }
}

enum BatchItemResult {
    Completed(TransferOutcome),
    Failed { error: String, cancelled: bool },
}

enum WorkerEvent {
    BatchStarted {
        ids: Vec<Uuid>,
    },
    Progress {
        id: Uuid,
        progress: TransferProgress,
    },
    Conflict {
        info: ConflictInfo,
    },
    BatchFinished {
        results: Vec<(Uuid, BatchItemResult)>,
    },
    /// Download initiated externally via macOS `NSFilePromiseProvider` (Remote -> Finder).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ExternalStarted {
        id: Uuid,
        display_name: String,
        remote_path: String,
        local_path: PathBuf,
        total: Option<u64>,
        source_mtime: Option<u64>,
        cancel_flag: Arc<AtomicBool>,
    },
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ExternalCompleted {
        id: Uuid,
        outcome: TransferOutcome,
    },
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ExternalFailed {
        id: Uuid,
        error: String,
        cancelled: bool,
    },
    /// Live directory currently being scanned by a streaming recursive folder transfer.
    ScanProgress {
        label: String,
    },
    /// Incremental batch of regular files discovered during a streaming folder transfer so
    /// workers begin uploading/downloading immediately without waiting for the full tree scan.
    ScanDiscovered {
        direction: TransferDirection,
        files: Vec<(PathBuf, String, String, u64, Option<u64>)>,
        created_dirs: usize,
    },
}

#[derive(Clone)]
enum ModalDialog {
    NewFolder {
        side: PaneSide,
        input: TextFieldState,
    },
    NewFile {
        side: PaneSide,
        input: TextFieldState,
    },
    Rename {
        side: PaneSide,
        old_name: String,
        input: TextFieldState,
    },
    Chmod {
        name: String,
        remote_path: String,
        mode: u32,
        input: TextFieldState,
    },
    ConfirmDelete {
        side: PaneSide,
        items: Vec<(String, bool, bool)>, // (name, is_dir, is_symlink)
    },
}

#[derive(Clone)]
struct ContextMenuState {
    side: PaneSide,
    entry_name: Option<String>,
    entry_is_dir: bool,
    pos: Point<Pixels>,
}

#[derive(Clone)]
struct PathMenuState {
    side: PaneSide,
    pos: Point<Pixels>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTextField {
    None,
    Filter,
    RemotePath,
    LocalPath,
    DialogInput,
}

/// Lightweight sorted/filtered SFTP remote row metadata.
///
/// Display strings (`display_name`, `formatted_size`, `formatted_mtime`, `formatted_perms`) are
/// formatted lazily on visible-row cache misses inside `SftpFileListView` so filtering/sorting
/// 50,000+ entries performs zero `localtime_r` syscalls and zero string formatting allocations.
#[derive(Debug, Clone)]
struct CachedRemoteRow {
    entry: SftpEntry,
    kind_label: &'static str,
    icon_kind: FileIconKind,
}

/// Lightweight sorted/filtered local file row metadata.
#[derive(Debug, Clone)]
struct CachedLocalRow {
    entry: LocalEntry,
    kind_label: &'static str,
    icon_kind: FileIconKind,
}

/// Standalone dual-pane SFTP file manager tab view.
pub struct SftpBrowserView {
    theme: Theme,
    ui_font_family: SharedString,
    mono_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,

    ssh_config: SshConfig,
    display_host: String,
    browse_session: SftpSession,
    conn_status: ConnectionStatus,

    // Layout & view toggles
    swap_panes: bool,
    show_hidden: bool,
    focused_pane: PaneSide,
    dock_open: bool,
    dock_tab: DockTab,
    filter_buf: TextFieldState,
    active_field: ActiveTextField,
    type_ahead_buf: String,
    type_ahead_at: Instant,
    type_ahead_side: PaneSide,

    // Remote pane state
    remote_path: String,
    remote_home: Option<String>,
    remote_back_stack: Vec<String>,
    remote_forward_stack: Vec<String>,
    remote_path_editing: bool,
    remote_path_buf: TextFieldState,
    remote_entries: Vec<SftpEntry>,
    remote_selected: HashSet<String>,
    remote_anchor: Option<String>,
    remote_cursor: Option<String>,
    remote_sort_col: SortColumn,
    remote_sort_asc: bool,
    remote_loading: bool,
    remote_error: Option<String>,
    remote_list_view: Entity<SftpFileListView>,

    // Local pane state
    local_home: Option<PathBuf>,
    local_path: PathBuf,
    local_back_stack: Vec<PathBuf>,
    local_forward_stack: Vec<PathBuf>,
    local_path_editing: bool,
    local_path_buf: TextFieldState,
    local_entries: Vec<LocalEntry>,
    local_selected: HashSet<String>,
    local_anchor: Option<String>,
    local_cursor: Option<String>,
    local_sort_col: SortColumn,
    local_sort_asc: bool,
    local_error: Option<String>,
    local_list_view: Entity<SftpFileListView>,

    // Transfer queue & conflict handling (O(1) lookup, decoupled pipelined worker pool, virtualized list)
    worker_sessions: Vec<SftpSession>,
    dispatch: Arc<queue::TransferDispatchState>,
    queue: Vec<TransferItem>,
    queue_index: HashMap<Uuid, usize>,
    queue_counts: QueueCounts,
    queue_scroll: UniformListScrollHandle,
    queue_paused: bool,
    default_conflict_policy: Option<TransferConflictPolicy>,
    conflict_apply_all: bool,
    active_conflict: Option<ConflictInfo>,
    pending_conflicts: VecDeque<ConflictInfo>,
    worker_tx: async_channel::Sender<WorkerEvent>,
    _worker_rx_task: Task<()>,

    // Debounced auto-refresh & tab-state emission during large batches
    pending_local_refresh: bool,
    pending_remote_refresh: bool,
    last_auto_refresh: Instant,
    last_state_emit: Instant,

    // Cached sorted/filtered, pre-formatted directory snapshots (rebuilt only on dir/filter/sort/date change)
    cached_filter_text: String,
    cached_remote_view: Arc<Vec<CachedRemoteRow>>,
    cached_local_view: Arc<Vec<CachedLocalRow>>,
    remote_view_gen: u64,
    local_view_gen: u64,
    remote_view_dirty: bool,
    local_view_dirty: bool,

    // Activity log (O(1) ring buffer, virtualized list, batch coalescing, read-only text selection)
    dock_height: f32,
    dock_resizing: Option<(f32, f32)>,
    log_entries: VecDeque<ActivityLogEntry>,
    next_log_seq: u64,
    log_scroll: UniformListScrollHandle,
    log_viewport_bounds: Rc<RefCell<Option<Bounds<Pixels>>>>,
    log_scrollbar_dragging: Option<f32>,
    log_scrollbar_hovered: bool,
    log_layout: Rc<RefCell<LogLayoutCache>>,
    log_frame_gen: Cell<u64>,
    log_selection: Option<(LogTextPos, LogTextPos)>,
    log_dragging: bool,
    log_focused: bool,
    has_unread_log_error: bool,
    batch_log: Option<BatchLogSummary>,

    // Overlays inside the SFTP tab
    prefs: SftpViewPrefs,
    dialog: Option<ModalDialog>,
    dialog_error: Option<String>,
    context_menu: Option<ContextMenuState>,
    path_menu: Option<PathMenuState>,
    column_menu: Option<Point<Pixels>>,

    // Drag-and-drop state (inter-pane Remote <-> Local, Finder/Explorer <-> Fjord)
    drop_target: Option<DropTargetState>,
    remote_pane_bounds: Rc<RefCell<Option<Bounds<Pixels>>>>,
    local_pane_bounds: Rc<RefCell<Option<Bounds<Pixels>>>>,
    native_drag_active: bool,
    _native_drag_task: Option<Task<()>>,
    pending_plain_click: Option<(PaneSide, String)>,
    last_os_progress_milli: Option<u16>,

    // Background browse / mutation / tree walk / preview / native menu / remote edit watch tasks
    local_scans_in_flight: usize,
    remote_scans_in_flight: usize,
    active_scan_cancels: Vec<Arc<AtomicBool>>,
    active_scan_label: Option<String>,
    status_snapshot: RefCell<Option<CachedStatusSnapshot>>,
    barber_pole_epoch: Instant,
    watched_edits: Vec<WatchedRemoteEdit>,
    _edit_watch_task: Option<Task<()>>,
    _remote_task: Option<Task<()>>,
    bg_tasks: HashMap<u64, Task<()>>,
    next_bg_task_id: u64,
    _menu_task: Option<Task<()>>,
}

impl EventEmitter<SftpViewEvent> for SftpBrowserView {}

impl Focusable for SftpBrowserView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for SftpBrowserView {
    fn drop(&mut self) {
        // Cancel any in-flight folder scans, stop persistent workers, and abort active transfers.
        self.dispatch.shutdown();
        for cancel in &self.active_scan_cancels {
            cancel.store(true, Ordering::Release);
        }
        for item in &self.queue {
            item.cancel_flag.store(true, Ordering::Release);
        }
        if self.last_os_progress_milli.take().is_some() {
            native_menu::set_transfer_progress(None, None);
        }
    }
}

fn parse_default_conflict_policy(raw: &str) -> Option<TransferConflictPolicy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "overwrite" => Some(TransferConflictPolicy::Overwrite),
        "resume" => Some(TransferConflictPolicy::Resume),
        "overwrite_if_newer" => Some(TransferConflictPolicy::OverwriteIfNewer),
        "skip" => Some(TransferConflictPolicy::Skip),
        _ => None,
    }
}

impl SftpBrowserView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ssh_config: SshConfig,
        display_label: Option<String>,
        theme: Theme,
        prefs: SftpViewPrefs,
        ui_font_family: SharedString,
        mono_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let display_host = display_label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ssh_config.display_target());
        let browse_session = SftpSession::new(ssh_config.clone());
        let ssh_config = ssh_config.without_password();
        let worker_sessions: Vec<SftpSession> = (0..MAX_WORKER_POOL_CAP)
            .map(|_| browse_session.clone_for_worker())
            .collect();
        let local_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));

        // Coalesce high-frequency progress/completion bursts to ~30 Hz so thousands of tiny files
        // never starve the GPUI main thread, while keeping idle first-event & conflict latency 0ms.
        // Transfer workers pull directly from `TransferDispatchState` and NEVER wait on this UI loop.
        let (worker_tx, worker_rx) = async_channel::bounded::<WorkerEvent>(2048);
        let worker_rx_task = cx.spawn(async move |weak, cx| {
            let mut last_flush = Instant::now() - Duration::from_secs(1);
            while let Ok(first) = worker_rx.recv().await {
                let mut batch = vec![first];
                let mut has_conflict = matches!(batch[0], WorkerEvent::Conflict { .. });
                while let Ok(next) = worker_rx.try_recv() {
                    if matches!(next, WorkerEvent::Conflict { .. }) {
                        has_conflict = true;
                    }
                    batch.push(next);
                    if batch.len() >= 512 {
                        break;
                    }
                }
                if !has_conflict {
                    let elapsed = last_flush.elapsed();
                    if elapsed < UI_EVENT_COALESCE_INTERVAL {
                        cx.background_executor()
                            .timer(UI_EVENT_COALESCE_INTERVAL - elapsed)
                            .await;
                        while let Ok(next) = worker_rx.try_recv() {
                            batch.push(next);
                            if batch.len() >= 1024 {
                                break;
                            }
                        }
                    }
                }
                last_flush = Instant::now();
                let alive = cx.update(|cx| {
                    let Some(entity) = weak.upgrade() else {
                        return false;
                    };
                    entity.update(cx, |this, cx| {
                        this.handle_worker_events(batch, cx);
                    });
                    true
                });
                if !alive {
                    break;
                }
            }
        });

        browse_session.set_scp_fallback(prefs.allow_scp_fallback);
        let initial_show_hidden = prefs.show_hidden;
        let initial_conflict_policy = parse_default_conflict_policy(&prefs.conflict_policy);
        let initial_max_concurrent = (prefs.max_concurrent as usize).clamp(1, MAX_WORKER_POOL_CAP);
        let dispatch = Arc::new(queue::TransferDispatchState::new(
            initial_max_concurrent,
            initial_conflict_policy,
        ));
        for (slot, session) in worker_sessions.iter().enumerate() {
            queue::spawn_persistent_worker(
                slot,
                session.clone(),
                Arc::clone(&dispatch),
                worker_tx.clone(),
                cx,
            );
        }
        let now = Instant::now();
        let parent_entity = cx.entity();
        let remote_list_view = cx.new(|cx| SftpFileListView::new(PaneSide::Remote, &parent_entity, cx));
        let local_list_view = cx.new(|cx| SftpFileListView::new(PaneSide::Local, &parent_entity, cx));
        let mut view = Self {
            theme,
            ui_font_family,
            mono_font_family,
            focus_handle,
            needs_initial_focus: true,
            ssh_config,
            display_host: display_host.clone(),
            browse_session,
            conn_status: ConnectionStatus::Connecting,
            swap_panes: false,
            show_hidden: initial_show_hidden,
            focused_pane: PaneSide::Remote,
            dock_open: false,
            dock_tab: DockTab::Queue,
            filter_buf: TextFieldState::new(),
            active_field: ActiveTextField::None,
            type_ahead_buf: String::new(),
            type_ahead_at: now - TYPE_AHEAD_TIMEOUT,
            type_ahead_side: PaneSide::Remote,
            remote_path: ".".to_string(),
            remote_home: None,
            remote_back_stack: Vec::new(),
            remote_forward_stack: Vec::new(),
            remote_path_editing: false,
            remote_path_buf: TextFieldState::new(),
            remote_entries: Vec::new(),
            remote_selected: HashSet::new(),
            remote_anchor: None,
            remote_cursor: None,
            remote_sort_col: SortColumn::Name,
            remote_sort_asc: true,
            remote_loading: true,
            remote_error: None,
            remote_list_view,
            local_home: dirs::home_dir(),
            local_path: local_home.clone(),
            local_back_stack: Vec::new(),
            local_forward_stack: Vec::new(),
            local_path_editing: false,
            local_path_buf: TextFieldState::new(),
            local_entries: Vec::new(),
            local_selected: HashSet::new(),
            local_anchor: None,
            local_cursor: None,
            local_sort_col: SortColumn::Name,
            local_sort_asc: true,
            local_error: None,
            local_list_view,
            worker_sessions,
            dispatch,
            queue: Vec::new(),
            queue_index: HashMap::new(),
            queue_counts: QueueCounts::default(),
            queue_scroll: UniformListScrollHandle::new(),
            queue_paused: false,
            default_conflict_policy: initial_conflict_policy,
            conflict_apply_all: false,
            active_conflict: None,
            pending_conflicts: VecDeque::new(),
            worker_tx,
            _worker_rx_task: worker_rx_task,
            pending_local_refresh: false,
            pending_remote_refresh: false,
            last_auto_refresh: now,
            last_state_emit: now,
            cached_filter_text: String::new(),
            cached_remote_view: Arc::new(Vec::new()),
            cached_local_view: Arc::new(Vec::new()),
            remote_view_gen: 1,
            local_view_gen: 1,
            remote_view_dirty: true,
            local_view_dirty: true,
            dock_height: 190.0,
            dock_resizing: None,
            log_entries: VecDeque::with_capacity(128),
            next_log_seq: 1,
            log_scroll: UniformListScrollHandle::new(),
            log_viewport_bounds: Rc::new(RefCell::new(None)),
            log_scrollbar_dragging: None,
            log_scrollbar_hovered: false,
            log_layout: Rc::new(RefCell::new(LogLayoutCache::default())),
            log_frame_gen: Cell::new(0),
            log_selection: None,
            log_dragging: false,
            log_focused: false,
            has_unread_log_error: false,
            batch_log: None,
            prefs,
            dialog: None,
            dialog_error: None,
            context_menu: None,
            path_menu: None,
            column_menu: None,
            drop_target: None,
            remote_pane_bounds: Rc::new(RefCell::new(None)),
            local_pane_bounds: Rc::new(RefCell::new(None)),
            native_drag_active: false,
            _native_drag_task: None,
            pending_plain_click: None,
            last_os_progress_milli: None,
            local_scans_in_flight: 0,
            remote_scans_in_flight: 0,
            active_scan_cancels: Vec::new(),
            active_scan_label: None,
            status_snapshot: RefCell::new(None),
            barber_pole_epoch: now,
            watched_edits: Vec::new(),
            _edit_watch_task: None,
            _remote_task: None,
            bg_tasks: HashMap::new(),
            next_bg_task_id: 1,
            _menu_task: None,
        };

        view.push_log(
            LogLevel::Info,
            format!("Connecting SFTP session to {display_host}…"),
        );
        view.refresh_local();
        view.navigate_remote(".".to_string(), cx);
        view
    }

    pub(super) fn alloc_bg_task_id(&mut self) -> u64 {
        let id = self.next_bg_task_id;
        self.next_bg_task_id = self.next_bg_task_id.wrapping_add(1);
        id
    }

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    /// Immediately zeroize any RAM-cached session password, cancel queued/active transfers,
    /// and disconnect all live SFTP channels/transports (called whenever the encrypted vault locks).
    pub fn purge_cached_credentials(&mut self, cx: &mut Context<Self>) {
        self.dispatch.clear_pending();
        for cancel in &self.active_scan_cancels {
            cancel.store(true, Ordering::Release);
        }
        for item in &mut self.queue {
            if matches!(
                item.status,
                TransferStatus::Queued
                    | TransferStatus::Running
                    | TransferStatus::AwaitingConflict
            ) {
                item.cancel_flag.store(true, Ordering::Release);
                item.status = TransferStatus::Cancelled;
            }
        }
        self.browse_session.purge_cached_credentials();
        for ws in &self.worker_sessions {
            ws.purge_cached_credentials();
        }
        cx.notify();
    }

    pub fn set_prefs(&mut self, prefs: SftpViewPrefs, cx: &mut Context<Self>) {
        let view_changed = self.prefs.folders_first != prefs.folders_first
            || self.prefs.date_format != prefs.date_format
            || self.prefs.show_hidden != prefs.show_hidden;
        if self.prefs.show_hidden != prefs.show_hidden {
            self.show_hidden = prefs.show_hidden;
        }
        if self.prefs.conflict_policy != prefs.conflict_policy {
            self.default_conflict_policy = parse_default_conflict_policy(&prefs.conflict_policy);
        }
        if self.prefs.allow_scp_fallback != prefs.allow_scp_fallback {
            self.browse_session.set_scp_fallback(prefs.allow_scp_fallback);
        }
        self.prefs = prefs;
        self.dispatch.sync_config(
            self.queue_paused,
            self.max_concurrent_transfers(),
            self.default_conflict_policy,
        );
        if view_changed {
            self.remote_view_dirty = true;
            self.local_view_dirty = true;
        }
        self.pump_queue(cx);
        cx.notify();
    }

    fn update_prefs_and_persist(
        &mut self,
        f: impl FnOnce(&mut SftpViewPrefs),
        cx: &mut Context<Self>,
    ) {
        let prev_folders_first = self.prefs.folders_first;
        let prev_date_format = self.prefs.date_format.clone();
        f(&mut self.prefs);
        if self.prefs.folders_first != prev_folders_first
            || self.prefs.date_format != prev_date_format
        {
            self.remote_view_dirty = true;
            self.local_view_dirty = true;
        }
        cx.emit(SftpViewEvent::PrefsChanged(self.prefs.clone()));
        cx.notify();
    }

    pub fn display_host(&self) -> &str {
        &self.display_host
    }

    pub fn ssh_target_key(&self) -> String {
        format!(
            "{}@{}:{}",
            self.ssh_config.username, self.ssh_config.host, self.ssh_config.port
        )
    }

    /// Number of running + queued + awaiting-conflict transfers (O(1), used by Workspace tab indicator).
    pub fn active_transfer_count(&self) -> usize {
        self.queue_counts.active()
    }

    pub fn has_active_transfers(&self) -> bool {
        self.queue_counts.active() > 0
    }

    pub(super) fn max_concurrent_transfers(&self) -> usize {
        (self.prefs.max_concurrent as usize).clamp(1, MAX_WORKER_POOL_CAP)
    }

    /// Aggregate transferred/total bytes, combined throughput, and estimated remaining time
    /// across all non-failed/non-cancelled transfers currently in the queue.
    pub(super) fn queue_eta_summary(&self) -> Option<(u64, u64, f64, Option<u64>)> {
        if self.queue_counts.active() == 0 {
            return None;
        }
        let mut transferred = 0u64;
        let mut total = 0u64;
        let mut speed_bps = 0.0f64;
        for item in &self.queue {
            match item.status {
                TransferStatus::Completed => {
                    let sz = item.total.unwrap_or(item.transferred);
                    transferred = transferred.saturating_add(sz);
                    total = total.saturating_add(sz);
                }
                TransferStatus::Running => {
                    let sz = item.total.unwrap_or(item.transferred);
                    transferred = transferred.saturating_add(item.transferred.min(sz));
                    total = total.saturating_add(sz);
                    if item.speed_bps.is_finite() && item.speed_bps > 0.0 {
                        speed_bps += item.speed_bps;
                    }
                }
                TransferStatus::Queued | TransferStatus::AwaitingConflict => {
                    if let Some(sz) = item.total {
                        total = total.saturating_add(sz);
                    }
                }
                TransferStatus::Skipped | TransferStatus::Cancelled | TransferStatus::Failed(_) => {}
            }
        }
        let remaining = total.saturating_sub(transferred);
        if speed_bps <= 1.0
            && let Some(batch) = &self.batch_log
        {
            speed_bps = batch.wall_speed_bps();
        }
        let eta_secs = if speed_bps > 64.0 && remaining > 0 {
            Some((remaining as f64 / speed_bps).ceil() as u64)
        } else {
            None
        };
        Some((transferred, total, speed_bps, eta_secs))
    }

    pub(super) fn register_watched_edit(
        &mut self,
        local_path: PathBuf,
        remote_path: String,
        display_name: String,
        auto_upload: bool,
        cx: &mut Context<Self>,
    ) {
        let sig = file_mtime_size(&local_path);
        if let Some(existing) = self
            .watched_edits
            .iter_mut()
            .find(|e| e.local_path == local_path && e.remote_path == remote_path)
        {
            existing.last_seen_sig = sig;
            existing.auto_upload = existing.auto_upload || auto_upload;
            existing.pending_upload = false;
        } else {
            if self.watched_edits.len() >= 16 {
                self.watched_edits.remove(0);
            }
            self.watched_edits.push(WatchedRemoteEdit {
                local_path,
                remote_path,
                display_name,
                last_seen_sig: sig,
                auto_upload,
                pending_upload: false,
            });
        }
        self.ensure_edit_watcher(cx);
        cx.notify();
    }

    fn ensure_edit_watcher(&mut self, cx: &mut Context<Self>) {
        if self._edit_watch_task.is_some() || self.watched_edits.is_empty() {
            return;
        }
        let task = cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(750))
                    .await;

                type FileSig = (std::time::SystemTime, u64);
                let probes: Option<Vec<(PathBuf, Option<FileSig>)>> = cx.update(|cx| {
                    let entity = weak.upgrade()?;
                    let list = entity
                        .read(cx)
                        .watched_edits
                        .iter()
                        .map(|e| (e.local_path.clone(), e.last_seen_sig))
                        .collect::<Vec<_>>();
                    if list.is_empty() { None } else { Some(list) }
                });
                let Some(probes) = probes else {
                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, _| {
                                this._edit_watch_task = None;
                            });
                        }
                    });
                    break;
                };

                let changed_paths: Vec<(PathBuf, (std::time::SystemTime, u64))> = cx
                    .background_executor()
                    .spawn(async move {
                        let mut changed = Vec::new();
                        for (path, prev_sig) in probes {
                            if let Some(cur) = file_mtime_size(&path)
                                && Some(cur) != prev_sig
                            {
                                changed.push((path, cur));
                            }
                        }
                        changed
                    })
                    .await;

                if changed_paths.is_empty() {
                    continue;
                }

                // Short settle wait so editors performing atomic saves finish flushing.
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;

                let alive = cx.update(|cx| {
                    let Some(entity) = weak.upgrade() else {
                        return false;
                    };
                    entity.update(cx, |this, cx| {
                        let mut to_upload: Vec<(PathBuf, String, String)> = Vec::new();
                        let mut pending_logs: Vec<String> = Vec::new();
                        let mut notified = false;
                        for (path, _) in changed_paths {
                            let latest_sig = file_mtime_size(&path);
                            if let Some(entry) = this
                                .watched_edits
                                .iter_mut()
                                .find(|e| e.local_path == path)
                            {
                                if latest_sig.is_none() || latest_sig == entry.last_seen_sig {
                                    continue;
                                }
                                entry.last_seen_sig = latest_sig;
                                if entry.auto_upload {
                                    entry.pending_upload = false;
                                    to_upload.push((
                                        entry.local_path.clone(),
                                        entry.remote_path.clone(),
                                        entry.display_name.clone(),
                                    ));
                                } else {
                                    entry.pending_upload = true;
                                    notified = true;
                                    pending_logs.push(format!(
                                        "Local edit detected for \"{}\" — ready to upload",
                                        entry.display_name
                                    ));
                                }
                            }
                        }
                        for msg in pending_logs {
                            this.push_log(LogLevel::Info, msg);
                        }
                        for (local_path, remote_path, display_name) in to_upload {
                            this.enqueue_watched_edit_upload(
                                local_path,
                                remote_path,
                                display_name,
                                true,
                                cx,
                            );
                            notified = true;
                        }
                        if notified {
                            cx.notify();
                        }
                    });
                    true
                });
                if !alive {
                    break;
                }
            }
        });
        self._edit_watch_task = Some(task);
    }

    pub(super) fn enqueue_watched_edit_upload(
        &mut self,
        local_path: PathBuf,
        remote_path: String,
        display_name: String,
        is_auto: bool,
        cx: &mut Context<Self>,
    ) {
        let meta = std::fs::symlink_metadata(&local_path).ok();
        let size = meta.as_ref().map(|m| m.len());
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        self.push_transfer_with_override(
            TransferDirection::Upload,
            local_path,
            remote_path,
            display_name.clone(),
            size,
            mtime,
            Some(TransferConflictPolicy::Overwrite),
        );
        let prefix = if is_auto { "AUTO-UPLOAD" } else { "UPLOAD EDIT" };
        self.push_log(
            LogLevel::Info,
            format!("{prefix} \"{display_name}\" (local save detected)"),
        );
        self.pump_queue(cx);
        cx.emit(SftpViewEvent::StateChanged);
        cx.notify();
    }

    fn render_edit_watch_banner(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = self.theme.clone();
        if let Some(pending) = self.watched_edits.iter().find(|e| e.pending_upload) {
            let local_path = pending.local_path.clone();
            let remote_path = pending.remote_path.clone();
            let display_name = pending.display_name.clone();
            let local_path_auto = local_path.clone();
            let remote_path_auto = remote_path.clone();
            let display_name_auto = display_name.clone();
            let local_path_dismiss = local_path.clone();
            return Some(
                div()
                    .flex_none()
                    .w_full()
                    .px(px(12.0))
                    .py(px(6.0))
                    .bg(theme.tab_active_bg)
                    .border_b_1()
                    .border_color(theme.accent.opacity(0.45))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_primary)
                            .child(format!(
                                "Local changes saved to \"{display_name}\" — upload back to server?"
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("sftp-edit-upload-once")
                                    .px(px(10.0))
                                    .h(px(24.0))
                                    .rounded(px(5.0))
                                    .bg(theme.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(px(11.0))
                                    .text_color(theme.accent_fg)
                                    .cursor_pointer()
                                    .hover(|h| h.opacity(0.9))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(e) = this
                                                .watched_edits
                                                .iter_mut()
                                                .find(|w| w.local_path == local_path)
                                            {
                                                e.pending_upload = false;
                                            }
                                            this.enqueue_watched_edit_upload(
                                                local_path.clone(),
                                                remote_path.clone(),
                                                display_name.clone(),
                                                false,
                                                cx,
                                            );
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Upload Changes"),
                            )
                            .child(
                                div()
                                    .id("sftp-edit-enable-auto")
                                    .px(px(10.0))
                                    .h(px(24.0))
                                    .rounded(px(5.0))
                                    .bg(theme.tab_hover_bg)
                                    .border_1()
                                    .border_color(theme.chrome_border)
                                    .flex()
                                    .items_center()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(e) = this
                                                .watched_edits
                                                .iter_mut()
                                                .find(|w| w.local_path == local_path_auto)
                                            {
                                                e.auto_upload = true;
                                                e.pending_upload = false;
                                            }
                                            this.enqueue_watched_edit_upload(
                                                local_path_auto.clone(),
                                                remote_path_auto.clone(),
                                                display_name_auto.clone(),
                                                true,
                                                cx,
                                            );
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Auto-Upload on Save"),
                            )
                            .child(
                                div()
                                    .id("sftp-edit-dismiss")
                                    .px(px(8.0))
                                    .h(px(24.0))
                                    .rounded(px(5.0))
                                    .flex()
                                    .items_center()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(e) = this
                                                .watched_edits
                                                .iter_mut()
                                                .find(|w| w.local_path == local_path_dismiss)
                                            {
                                                e.pending_upload = false;
                                            }
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Dismiss"),
                            ),
                    )
                    .into_any_element(),
            );
        }

        let auto_count = self.watched_edits.iter().filter(|e| e.auto_upload).count();
        if auto_count > 0 {
            let names: Vec<&str> = self
                .watched_edits
                .iter()
                .filter(|e| e.auto_upload)
                .map(|e| e.display_name.as_str())
                .take(2)
                .collect();
            let label = if auto_count == 1 {
                format!("Auto-uploading \"{}\" whenever saved locally", names[0])
            } else {
                format!("Auto-uploading {auto_count} remote files whenever saved locally")
            };
            return Some(
                div()
                    .flex_none()
                    .w_full()
                    .px(px(12.0))
                    .py(px(4.0))
                    .bg(theme.chrome_bg)
                    .border_b_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded(px(3.0))
                                    .bg(theme.status_active),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_secondary)
                                    .child(label),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-edit-stop-all")
                            .px(px(8.0))
                            .h(px(20.0))
                            .rounded(px(4.0))
                            .flex()
                            .items_center()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .cursor_pointer()
                            .hover(|h| {
                                h.bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.watched_edits.clear();
                                    this._edit_watch_task = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Stop Watching"),
                    )
                    .into_any_element(),
            );
        }
        None
    }

    fn set_item_status(&mut self, idx: usize, new_status: TransferStatus) {
        if let Some(item) = self.queue.get_mut(idx) {
            self.queue_counts.dec(&item.status);
            self.queue_counts.inc(&new_status);
            item.status = new_status;
        }
    }

    fn ensure_filtered_views_fresh(&mut self) {
        let current_filter = self.filter_buf.text();
        if current_filter != self.cached_filter_text {
            self.cached_filter_text = current_filter;
            self.remote_view_dirty = true;
            self.local_view_dirty = true;
        }
        if self.remote_view_dirty {
            let mut _perf = crate::perf::span("sftp.filter_rebuild.remote");
            self.cached_remote_view = Arc::new(self.compute_filtered_remote_rows());
            _perf.set_detail(format!("rows={}", self.cached_remote_view.len()));
            self.remote_view_gen = self.remote_view_gen.wrapping_add(1);
            self.remote_view_dirty = false;
        }
        if self.local_view_dirty {
            let mut _perf = crate::perf::span("sftp.filter_rebuild.local");
            self.cached_local_view = Arc::new(self.compute_filtered_local_rows());
            _perf.set_detail(format!("rows={}", self.cached_local_view.len()));
            self.local_view_gen = self.local_view_gen.wrapping_add(1);
            self.local_view_dirty = false;
        }
    }

    pub fn is_connecting(&self) -> bool {
        self.conn_status == ConnectionStatus::Connecting
    }

    pub fn has_error(&self) -> bool {
        self.conn_status == ConnectionStatus::Error
    }

    fn push_log(&mut self, level: LogLevel, message: String) {
        if self.log_entries.len() >= MAX_ACTIVITY_LOG_ENTRIES {
            self.log_entries.pop_front();
        }
        if level == LogLevel::Error && (!self.dock_open || self.dock_tab != DockTab::Log) {
            self.has_unread_log_error = true;
        }
        let seq = self.next_log_seq;
        self.next_log_seq = self.next_log_seq.wrapping_add(1);
        self.log_entries.push_back(ActivityLogEntry {
            seq,
            timestamp: current_hms(),
            level,
            message: sanitize_terminal_text(&message),
        });
    }

    fn compute_filtered_remote_rows(&self) -> Vec<CachedRemoteRow> {
        let entries = sort_remote_entries(
            &self.remote_entries,
            self.show_hidden,
            &self.cached_filter_text,
            self.remote_sort_col,
            self.remote_sort_asc,
            self.prefs.folders_first,
        );
        entries
            .into_iter()
            .map(|entry| {
                let (icon_kind, kind_label) =
                    classify_file_icon_and_kind(&entry.name, entry.is_dir, entry.is_symlink);
                CachedRemoteRow {
                    entry,
                    kind_label,
                    icon_kind,
                }
            })
            .collect()
    }

    fn compute_filtered_local_rows(&self) -> Vec<CachedLocalRow> {
        let entries = sort_local_entries(
            &self.local_entries,
            self.show_hidden,
            &self.cached_filter_text,
            self.local_sort_col,
            self.local_sort_asc,
            self.prefs.folders_first,
        );
        entries
            .into_iter()
            .map(|entry| {
                let (icon_kind, kind_label) =
                    classify_file_icon_and_kind(&entry.name, entry.is_dir, entry.is_symlink);
                CachedLocalRow {
                    entry,
                    kind_label,
                    icon_kind,
                }
            })
            .collect()
    }

    fn filtered_remote_entries(&self) -> Vec<SftpEntry> {
        if !self.remote_view_dirty && self.filter_buf.text() == self.cached_filter_text {
            self.cached_remote_view
                .iter()
                .map(|r| r.entry.clone())
                .collect()
        } else {
            sort_remote_entries(
                &self.remote_entries,
                self.show_hidden,
                &self.filter_buf.text(),
                self.remote_sort_col,
                self.remote_sort_asc,
                self.prefs.folders_first,
            )
        }
    }

    fn filtered_local_entries(&self) -> Vec<LocalEntry> {
        if !self.local_view_dirty && self.filter_buf.text() == self.cached_filter_text {
            self.cached_local_view
                .iter()
                .map(|r| r.entry.clone())
                .collect()
        } else {
            sort_local_entries(
                &self.local_entries,
                self.show_hidden,
                &self.filter_buf.text(),
                self.local_sort_col,
                self.local_sort_asc,
                self.prefs.folders_first,
            )
        }
    }

    fn refresh_local(&mut self) {
        let mut _perf = crate::perf::span_with_threshold("sftp.list_dir.local", 16_000);
        self.local_error = None;
        self.local_entries.clear();
        match std::fs::read_dir(&self.local_path) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let path = entry.path();
                    let lmeta = std::fs::symlink_metadata(&path).ok();
                    let is_symlink = lmeta
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink());
                    let meta = std::fs::metadata(&path).ok().or(lmeta);
                    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                    let size = meta.as_ref().map_or(0, |m| if is_dir { 0 } else { m.len() });
                    #[cfg(unix)]
                    let permissions = {
                        use std::os::unix::fs::PermissionsExt;
                        meta.as_ref().map_or(0, |m| m.permissions().mode())
                    };
                    #[cfg(not(unix))]
                    let permissions = 0u32;
                    let mtime = meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs());
                    self.local_entries.push(LocalEntry {
                        name,
                        path,
                        is_dir,
                        is_symlink,
                        size,
                        permissions,
                        mtime,
                    });
                }
            }
            Err(err) => {
                let msg = format!("Could not read {}: {err}", self.local_path.display());
                self.local_error = Some(msg.clone());
                self.push_log(LogLevel::Error, msg);
            }
        }
        self.local_selected
            .retain(|name| self.local_entries.iter().any(|e| &e.name == name));
        self.local_view_dirty = true;
        _perf.set_detail(format!("entries={}", self.local_entries.len()));
    }

    fn can_go_back(&self, side: PaneSide) -> bool {
        match side {
            PaneSide::Remote => !self.remote_back_stack.is_empty(),
            PaneSide::Local => !self.local_back_stack.is_empty(),
        }
    }

    fn can_go_forward(&self, side: PaneSide) -> bool {
        match side {
            PaneSide::Remote => !self.remote_forward_stack.is_empty(),
            PaneSide::Local => !self.local_forward_stack.is_empty(),
        }
    }

    fn go_back(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        match side {
            PaneSide::Remote => {
                if let Some(prev) = self.remote_back_stack.pop() {
                    if !self.remote_path.is_empty() && self.remote_path != "." {
                        push_history_capped(&mut self.remote_forward_stack, self.remote_path.clone());
                    }
                    self.navigate_remote_inner(prev, false, cx);
                }
            }
            PaneSide::Local => {
                if let Some(prev) = self.local_back_stack.pop() {
                    push_history_capped(&mut self.local_forward_stack, self.local_path.clone());
                    self.navigate_local_inner(prev, false, cx);
                }
            }
        }
    }

    fn go_forward(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        match side {
            PaneSide::Remote => {
                if let Some(next) = self.remote_forward_stack.pop() {
                    if !self.remote_path.is_empty() && self.remote_path != "." {
                        push_history_capped(&mut self.remote_back_stack, self.remote_path.clone());
                    }
                    self.navigate_remote_inner(next, false, cx);
                }
            }
            PaneSide::Local => {
                if let Some(next) = self.local_forward_stack.pop() {
                    push_history_capped(&mut self.local_back_stack, self.local_path.clone());
                    self.navigate_local_inner(next, false, cx);
                }
            }
        }
    }

    fn navigate_local(&mut self, target: PathBuf, cx: &mut Context<Self>) {
        self.navigate_local_inner(target, true, cx);
    }

    fn navigate_local_inner(
        &mut self,
        target: PathBuf,
        record_history: bool,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb("sftp:navigate_local");
        let resolved = if target.is_dir() {
            target
        } else {
            self.local_error = Some(format!("Not a directory: {}", target.display()));
            cx.notify();
            return;
        };
        let changed_dir = self.local_path != resolved;
        if changed_dir && record_history {
            push_history_capped(&mut self.local_back_stack, self.local_path.clone());
            self.local_forward_stack.clear();
        }
        self.local_path = resolved;
        self.local_path_editing = false;
        if changed_dir {
            self.local_selected.clear();
            self.local_anchor = None;
            self.local_cursor = None;
            self.type_ahead_buf.clear();
            self.local_list_view.update(cx, |list, cx| {
                list.scroll_to_top(cx);
            });
        }
        self.refresh_local();
        cx.notify();
    }

    fn navigate_remote(&mut self, path: String, cx: &mut Context<Self>) {
        self.navigate_remote_inner(path, true, cx);
    }

    fn navigate_remote_inner(
        &mut self,
        path: String,
        record_history: bool,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb("sftp:navigate_remote");
        let prev_remote_path = self.remote_path.clone();
        self.remote_loading = true;
        self.remote_error = None;
        self.remote_path_editing = false;
        self.type_ahead_buf.clear();
        if self.conn_status != ConnectionStatus::Connected {
            self.conn_status = ConnectionStatus::Connecting;
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }

        let session = self.browse_session.clone();
        let requested = path.clone();
        let list_t0 = Instant::now();
        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { session.list_directory_blocking(path) })
                .await;
            if crate::perf::is_enabled() {
                let us = list_t0.elapsed().as_micros() as u64;
                let detail = match &result {
                    Ok(listing) => format!("entries={} ok=true", listing.entries.len()),
                    Err(_) => "ok=false".to_string(),
                };
                crate::perf::record_us("sftp.list_dir.remote", us, 250_000, Some(detail));
            }
            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.remote_loading = false;
                        match result {
                            Ok(listing) => {
                                let was_connecting =
                                    this.conn_status != ConnectionStatus::Connected;
                                this.conn_status = ConnectionStatus::Connected;
                                if this.remote_home.is_none() && requested == "." {
                                    this.remote_home = Some(listing.path.clone());
                                }
                                let changed_dir = this.remote_path != listing.path;
                                if changed_dir
                                    && record_history
                                    && !prev_remote_path.is_empty()
                                    && prev_remote_path != "."
                                {
                                    push_history_capped(
                                        &mut this.remote_back_stack,
                                        prev_remote_path,
                                    );
                                    this.remote_forward_stack.clear();
                                }
                                let count = listing.entries.len();
                                let shown_path = listing.path.clone();
                                this.remote_path = listing.path;
                                this.remote_entries = listing.entries;
                                this.remote_view_dirty = true;
                                this.remote_error = None;
                                if changed_dir {
                                    this.remote_selected.clear();
                                    this.remote_anchor = None;
                                    this.remote_cursor = None;
                                    this.type_ahead_buf.clear();
                                    this.remote_list_view.update(cx, |list, cx| {
                                        list.scroll_to_top(cx);
                                    });
                                } else {
                                    this.remote_selected.retain(|name| {
                                        this.remote_entries.iter().any(|e| &e.name == name)
                                    });
                                }
                                if was_connecting {
                                    this.push_log(
                                        LogLevel::Success,
                                        format!(
                                            "Connected to {} (SFTP v3) — {}",
                                            this.display_host, shown_path
                                        ),
                                    );
                                } else {
                                    this.push_log(
                                        LogLevel::Info,
                                        format!("LIST {shown_path} ({count} items)"),
                                    );
                                }
                            }
                            Err(err) => {
                                let is_conn_err = this.conn_status != ConnectionStatus::Connected
                                    || is_sftp_connection_error(&err);
                                if is_conn_err {
                                    this.conn_status = ConnectionStatus::Error;
                                }
                                this.remote_error = Some(err.clone());
                                this.push_log(
                                    LogLevel::Error,
                                    format!("LIST {requested} failed: {err}"),
                                );
                            }
                        }
                        cx.emit(SftpViewEvent::StateChanged);
                        cx.notify();
                    });
                }
            });
        });
        self._remote_task = Some(task);
    }

    fn reconnect_remote(&mut self, cx: &mut Context<Self>) {
        let session = self.browse_session.clone();
        let worker_sessions = self.worker_sessions.clone();
        let target = if self.remote_path.is_empty() {
            ".".to_string()
        } else {
            self.remote_path.clone()
        };
        self.conn_status = ConnectionStatus::Connecting;
        self.remote_loading = true;
        self.remote_error = None;
        self.push_log(
            LogLevel::Info,
            format!("Reconnecting SFTP session to {}…", self.display_host),
        );
        cx.emit(SftpViewEvent::StateChanged);
        cx.notify();

        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    session.reset_connection_blocking();
                    for ws in &worker_sessions {
                        ws.reset_connection_blocking();
                    }
                    session.list_directory_blocking(target)
                })
                .await;
            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.remote_loading = false;
                        match result {
                            Ok(listing) => {
                                this.conn_status = ConnectionStatus::Connected;
                                let shown_path = listing.path.clone();
                                let count = listing.entries.len();
                                this.remote_path = listing.path;
                                this.remote_entries = listing.entries;
                                this.remote_view_dirty = true;
                                this.remote_error = None;
                                this.push_log(
                                    LogLevel::Success,
                                    format!("Reconnected — {shown_path} ({count} items)"),
                                );
                            }
                            Err(err) => {
                                this.conn_status = ConnectionStatus::Error;
                                this.remote_error = Some(err.clone());
                                this.push_log(LogLevel::Error, format!("Reconnect failed: {err}"));
                            }
                        }
                        cx.emit(SftpViewEvent::StateChanged);
                        cx.notify();
                    });
                }
            });
        });
        self._remote_task = Some(task);
    }

    fn active_text_field_state(&self) -> Option<&TextFieldState> {
        match self.active_field {
            ActiveTextField::None => None,
            ActiveTextField::Filter => Some(&self.filter_buf),
            ActiveTextField::RemotePath => Some(&self.remote_path_buf),
            ActiveTextField::LocalPath => Some(&self.local_path_buf),
            ActiveTextField::DialogInput => match &self.dialog {
                Some(ModalDialog::NewFolder { input, .. })
                | Some(ModalDialog::NewFile { input, .. })
                | Some(ModalDialog::Rename { input, .. })
                | Some(ModalDialog::Chmod { input, .. }) => Some(input),
                _ => None,
            },
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        if key == "escape" {
            if self.context_menu.take().is_some()
                || self.path_menu.take().is_some()
                || self.column_menu.take().is_some()
            {
                cx.notify();
            } else if self.active_conflict.is_some() {
                // Skip the conflicting file on Escape so the queue doesn't stall.
                if let Some(c) = self.active_conflict.clone() {
                    self.apply_conflict_decision(
                        c.item_id,
                        TransferConflictPolicy::Skip,
                        false,
                        cx,
                    );
                }
            } else if self.dialog.take().is_some() {
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                cx.notify();
            } else if self.remote_path_editing || self.local_path_editing {
                self.remote_path_editing = false;
                self.local_path_editing = false;
                self.active_field = ActiveTextField::None;
                cx.notify();
            } else if self.active_field == ActiveTextField::Filter {
                self.active_field = ActiveTextField::None;
                cx.notify();
            } else if self.has_log_selection() {
                self.log_selection = None;
                self.log_dragging = false;
                cx.notify();
            } else if !self.type_ahead_buf.is_empty() {
                self.type_ahead_buf.clear();
                cx.notify();
            } else {
                self.clear_selection_for(self.focused_pane, cx);
            }
            cx.stop_propagation();
            return;
        }

        if key == "enter" {
            if self.dialog.is_some() {
                self.submit_dialog(cx);
                cx.stop_propagation();
                return;
            }
            if self.remote_path_editing {
                let target = self.remote_path_buf.text().trim().to_string();
                self.remote_path_editing = false;
                self.active_field = ActiveTextField::None;
                if !target.is_empty() {
                    self.navigate_remote(target, cx);
                } else {
                    cx.notify();
                }
                cx.stop_propagation();
                return;
            }
            if self.local_path_editing {
                let raw = self.local_path_buf.text();
                let expanded = fjord_vault::expand_user_path(&raw);
                self.local_path_editing = false;
                self.active_field = ActiveTextField::None;
                self.navigate_local(expanded, cx);
                cx.stop_propagation();
                return;
            }
            if self.active_field == ActiveTextField::None {
                self.activate_selected_in_focused_pane(cx);
                cx.stop_propagation();
                return;
            }
        }

        // Route typing to any active text input first.
        if let Some(field) = self.active_text_field_state().cloned()
            && field.handle_key_down(event, false, cx).handled
        {
            if let Some(ModalDialog::Chmod { mode, input, .. }) = &mut self.dialog
                && let Some(parsed) = parse_octal_mode(&input.text())
            {
                *mode = parsed;
            }
            self.dialog_error = None;
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if self.dialog.is_some() || self.active_conflict.is_some() {
            cx.stop_propagation();
            return;
        }

        // Keyboard shortcuts when browsing panes
        let primary_mod = if cfg!(target_os = "macos") {
            mods.platform
        } else {
            mods.control
        };
        if primary_mod && key.eq_ignore_ascii_case("l") {
            match self.focused_pane {
                PaneSide::Remote => {
                    self.remote_path_buf.set_text(self.remote_path.clone());
                    self.remote_path_buf.select_all();
                    self.remote_path_editing = true;
                    self.active_field = ActiveTextField::RemotePath;
                }
                PaneSide::Local => {
                    self.local_path_buf
                        .set_text(self.local_path.display().to_string());
                    self.local_path_buf.select_all();
                    self.local_path_editing = true;
                    self.active_field = ActiveTextField::LocalPath;
                }
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }
        if primary_mod
            && key.eq_ignore_ascii_case("c")
            && self.active_field == ActiveTextField::None
        {
            if self.copy_log_selection(cx) {
                cx.stop_propagation();
                return;
            }
            if self.focused_pane == PaneSide::Local && !self.local_selected.is_empty() {
                let paths: Vec<PathBuf> = self
                    .filtered_local_entries()
                    .into_iter()
                    .filter(|e| self.local_selected.contains(&e.name))
                    .map(|e| e.path)
                    .collect();
                if native_menu::write_clipboard_files(&paths) {
                    self.push_log(
                        LogLevel::Info,
                        format!(
                            "Copied {} local item{} to clipboard",
                            paths.len(),
                            if paths.len() == 1 { "" } else { "s" }
                        ),
                    );
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
            }
        }
        if primary_mod
            && key.eq_ignore_ascii_case("v")
            && self.active_field == ActiveTextField::None
            && self.focused_pane == PaneSide::Remote
        {
            let paths = native_menu::read_clipboard_files();
            if !paths.is_empty() {
                self.enqueue_local_paths_for_upload(paths, cx);
                cx.stop_propagation();
                return;
            }
        }
        if primary_mod && key.eq_ignore_ascii_case("a") && self.active_field == ActiveTextField::None
        {
            if self.log_focused && self.dock_open && self.dock_tab == DockTab::Log {
                self.select_all_log(cx);
                cx.stop_propagation();
                return;
            }
            match self.focused_pane {
                PaneSide::Remote => {
                    self.remote_selected = self
                        .filtered_remote_entries()
                        .into_iter()
                        .map(|e| e.name)
                        .collect();
                }
                PaneSide::Local => {
                    self.local_selected = self
                        .filtered_local_entries()
                        .into_iter()
                        .map(|e| e.name)
                        .collect();
                }
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }
        if ((cfg!(target_os = "macos") && primary_mod && key == "[")
            || (mods.alt && !mods.platform && !mods.control && key == "left"))
            && self.active_field == ActiveTextField::None
        {
            self.go_back(self.focused_pane, cx);
            cx.stop_propagation();
            return;
        }
        if ((cfg!(target_os = "macos") && primary_mod && key == "]")
            || (mods.alt && !mods.platform && !mods.control && key == "right"))
            && self.active_field == ActiveTextField::None
        {
            self.go_forward(self.focused_pane, cx);
            cx.stop_propagation();
            return;
        }

        if primary_mod && key.eq_ignore_ascii_case("r") {
            match self.focused_pane {
                PaneSide::Remote => {
                    let p = self.remote_path.clone();
                    self.navigate_remote(p, cx);
                }
                PaneSide::Local => {
                    self.refresh_local();
                    cx.notify();
                }
            }
            cx.stop_propagation();
            return;
        }

        if self.active_field == ActiveTextField::None {
            match key {
                "tab" => {
                    self.focused_pane = match self.focused_pane {
                        PaneSide::Remote => PaneSide::Local,
                        PaneSide::Local => PaneSide::Remote,
                    };
                    self.type_ahead_buf.clear();
                    cx.notify();
                    cx.stop_propagation();
                }
                "backspace" if primary_mod => {
                    // Cmd+Backspace (macOS) / Ctrl+Backspace: move local files to Trash (or
                    // confirm permanent delete with Shift or on Remote).
                    self.type_ahead_buf.clear();
                    self.trigger_delete_selected(mods.shift, window, cx);
                    cx.stop_propagation();
                }
                "delete" => {
                    self.type_ahead_buf.clear();
                    self.trigger_delete_selected(mods.shift, window, cx);
                    cx.stop_propagation();
                }
                "backspace" => {
                    self.type_ahead_buf.clear();
                    match self.focused_pane {
                        PaneSide::Remote => {
                            let parent = parent_remote_path(&self.remote_path);
                            if parent != self.remote_path {
                                self.navigate_remote(parent, cx);
                            }
                        }
                        PaneSide::Local => {
                            if let Some(parent) = self.local_path.parent() {
                                self.navigate_local(parent.to_path_buf(), cx);
                            }
                        }
                    }
                    cx.stop_propagation();
                }
                "down" | "up" => {
                    self.type_ahead_buf.clear();
                    self.move_selection(key == "down", mods.shift, cx);
                    cx.stop_propagation();
                }
                _ if !mods.platform && !mods.control && !mods.alt => {
                    // Type-to-select (like Finder / Windows File Explorer): typing e.g. "de"
                    // jumps straight to "Desktop", and repeating a letter cycles matches.
                    let typed = event
                        .keystroke
                        .key_char
                        .as_deref()
                        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                        .or_else(|| {
                            (key.chars().count() == 1 && !key.chars().any(char::is_control))
                                .then_some(key)
                        });
                    if let Some(ch) = typed {
                        let allow_space = !self.type_ahead_buf.is_empty()
                            && self.type_ahead_at.elapsed() <= TYPE_AHEAD_TIMEOUT
                            && self.type_ahead_side == self.focused_pane;
                        if ch != " " || allow_space {
                            self.handle_type_ahead(ch, cx);
                            cx.stop_propagation();
                        } else if ch == " " {
                            #[cfg(target_os = "macos")]
                            if self.trigger_quick_look_selected(cx) {
                                cx.stop_propagation();
                            }
                        }
                    } else if key == "space" {
                        #[cfg(target_os = "macos")]
                        if self.trigger_quick_look_selected(cx) {
                            cx.stop_propagation();
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_type_ahead(&mut self, text: &str, cx: &mut Context<Self>) {
        self.ensure_filtered_views_fresh();
        let now = Instant::now();
        if self.type_ahead_side != self.focused_pane
            || now.duration_since(self.type_ahead_at) > TYPE_AHEAD_TIMEOUT
        {
            self.type_ahead_buf.clear();
        }
        self.type_ahead_side = self.focused_pane;
        self.type_ahead_at = now;
        for c in text.chars() {
            for lc in c.to_lowercase() {
                self.type_ahead_buf.push(lc);
            }
        }

        match self.focused_pane {
            PaneSide::Remote => {
                let items = Arc::clone(&self.cached_remote_view);
                let names: Vec<&str> = items.iter().map(|r| r.entry.name.as_str()).collect();
                let cur_idx = self
                    .remote_cursor
                    .as_ref()
                    .or(self.remote_anchor.as_ref())
                    .and_then(|a| items.iter().position(|r| &r.entry.name == a));
                if let Some(idx) = find_type_ahead_match(&names, &self.type_ahead_buf, cur_idx) {
                    let name = items[idx].entry.name.clone();
                    self.remote_selected.clear();
                    self.remote_selected.insert(name.clone());
                    self.remote_anchor = Some(name.clone());
                    self.remote_cursor = Some(name);
                    let total = items.len();
                    self.remote_list_view.update(cx, |list, cx| {
                        list.scroll_to_item_nearest(idx, total, cx);
                    });
                    cx.notify();
                }
            }
            PaneSide::Local => {
                let items = Arc::clone(&self.cached_local_view);
                let names: Vec<&str> = items.iter().map(|r| r.entry.name.as_str()).collect();
                let cur_idx = self
                    .local_cursor
                    .as_ref()
                    .or(self.local_anchor.as_ref())
                    .and_then(|a| items.iter().position(|r| &r.entry.name == a));
                if let Some(idx) = find_type_ahead_match(&names, &self.type_ahead_buf, cur_idx) {
                    let name = items[idx].entry.name.clone();
                    self.local_selected.clear();
                    self.local_selected.insert(name.clone());
                    self.local_anchor = Some(name.clone());
                    self.local_cursor = Some(name);
                    let total = items.len();
                    self.local_list_view.update(cx, |list, cx| {
                        list.scroll_to_item_nearest(idx, total, cx);
                    });
                    cx.notify();
                }
            }
        }
    }

    fn move_selection(&mut self, down: bool, extend: bool, cx: &mut Context<Self>) {
        self.ensure_filtered_views_fresh();
        match self.focused_pane {
            PaneSide::Remote => {
                let items = Arc::clone(&self.cached_remote_view);
                let names: Vec<&str> = items.iter().map(|r| r.entry.name.as_str()).collect();
                let Some((selected, anchor, cursor, scroll_idx)) = compute_arrow_selection(
                    &names,
                    self.remote_anchor.as_deref(),
                    self.remote_cursor.as_deref(),
                    down,
                    extend,
                ) else {
                    return;
                };
                self.remote_selected = selected;
                self.remote_anchor = Some(anchor);
                self.remote_cursor = Some(cursor);
                let total = items.len();
                self.remote_list_view.update(cx, |list, cx| {
                    list.scroll_to_item_nearest(scroll_idx, total, cx);
                });
            }
            PaneSide::Local => {
                let items = Arc::clone(&self.cached_local_view);
                let names: Vec<&str> = items.iter().map(|r| r.entry.name.as_str()).collect();
                let Some((selected, anchor, cursor, scroll_idx)) = compute_arrow_selection(
                    &names,
                    self.local_anchor.as_deref(),
                    self.local_cursor.as_deref(),
                    down,
                    extend,
                ) else {
                    return;
                };
                self.local_selected = selected;
                self.local_anchor = Some(anchor);
                self.local_cursor = Some(cursor.clone());
                let total = items.len();
                self.local_list_view.update(cx, |list, cx| {
                    list.scroll_to_item_nearest(scroll_idx, total, cx);
                });
                let preview_path = self.local_path.join(&cursor);
                if preview_path.is_file() {
                    native_menu::update_quick_look_if_visible(&preview_path);
                }
            }
        }
        cx.notify();
    }

    fn trigger_delete_selected(
        &mut self,
        permanent: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let side = self.focused_pane;
        let items: Vec<(String, bool, bool)> = match side {
            PaneSide::Remote => self
                .remote_entries
                .iter()
                .filter(|e| self.remote_selected.contains(&e.name))
                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                .collect(),
            PaneSide::Local => self
                .local_entries
                .iter()
                .filter(|e| self.local_selected.contains(&e.name))
                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                .collect(),
        };
        if items.is_empty() {
            return;
        }
        if side == PaneSide::Local && !permanent && native_menu::supports_trash() {
            self.trash_local_items(items, cx);
        } else {
            self.prompt_permanent_delete(side, items, window, cx);
        }
    }

    #[cfg(target_os = "macos")]
    fn trigger_quick_look_selected(&mut self, cx: &mut Context<Self>) -> bool {
        match self.focused_pane {
            PaneSide::Local => {
                let target_name = self
                    .local_cursor
                    .as_ref()
                    .filter(|n| self.local_selected.contains(*n))
                    .cloned()
                    .or_else(|| self.local_selected.iter().next().cloned());
                let Some(name) = target_name else {
                    return false;
                };
                let path = self.local_path.join(&name);
                if path.is_file() {
                    native_menu::quick_look_path(&path);
                    return true;
                }
                false
            }
            PaneSide::Remote => {
                let target_name = self
                    .remote_cursor
                    .as_ref()
                    .filter(|n| self.remote_selected.contains(*n))
                    .cloned()
                    .or_else(|| self.remote_selected.iter().next().cloned());
                let Some(name) = target_name else {
                    return false;
                };
                let is_file = self
                    .remote_entries
                    .iter()
                    .find(|e| e.name == name)
                    .is_some_and(|e| !e.is_dir);
                if is_file {
                    self.open_remote_file_in_os(name, None, true, false, false, cx);
                    return true;
                }
                false
            }
        }
    }

    fn handle_file_row_left_click(
        &mut self,
        side: PaneSide,
        idx: usize,
        ev: &gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        crate::diagnostics::record_breadcrumb(match (side, ev.click_count >= 2) {
            (PaneSide::Remote, true) => "sftp:remote_row_double_click",
            (PaneSide::Remote, false) => "sftp:remote_row_click",
            (PaneSide::Local, true) => "sftp:local_row_double_click",
            (PaneSide::Local, false) => "sftp:local_row_click",
        });
        self.focus_handle.focus(window, cx);
        self.focused_pane = side;
        self.log_focused = false;
        self.active_field = ActiveTextField::None;
        self.context_menu = None;
        self.pending_plain_click = None;
        let multi = ev.modifiers.platform || ev.modifiers.control;

        match side {
            PaneSide::Remote => {
                let Some(clicked) = self.cached_remote_view.get(idx).cloned() else {
                    return;
                };
                let entry_name = clicked.entry.name.clone();
                let entry_is_dir = clicked.entry.is_dir;
                if ev.click_count >= 2 {
                    if entry_is_dir {
                        let next = join_remote_path(&self.remote_path, &entry_name);
                        self.navigate_remote(next, cx);
                    } else {
                        self.enqueue_remote_entries_for_download(vec![clicked.entry], cx);
                    }
                } else if ev.modifiers.shift
                    && let Some(anchor) = &self.remote_anchor
                    && let Some(a_idx) = self
                        .cached_remote_view
                        .iter()
                        .position(|r| &r.entry.name == anchor)
                {
                    let (lo, hi) = if a_idx <= idx { (a_idx, idx) } else { (idx, a_idx) };
                    self.remote_selected.clear();
                    for r in &self.cached_remote_view[lo..=hi] {
                        self.remote_selected.insert(r.entry.name.clone());
                    }
                    self.remote_cursor = Some(entry_name);
                } else if multi {
                    if !self.remote_selected.remove(&entry_name) {
                        self.remote_selected.insert(entry_name.clone());
                    }
                    self.remote_anchor = Some(entry_name.clone());
                    self.remote_cursor = Some(entry_name);
                } else if self.remote_selected.len() > 1 && self.remote_selected.contains(&entry_name) {
                    // Defer collapsing multi-selection until mouse-up so dragging an already-
                    // selected row drags the entire selection (matching Finder).
                    self.pending_plain_click = Some((PaneSide::Remote, entry_name));
                } else {
                    self.remote_selected.clear();
                    self.remote_selected.insert(entry_name.clone());
                    self.remote_anchor = Some(entry_name.clone());
                    self.remote_cursor = Some(entry_name);
                }
            }
            PaneSide::Local => {
                let Some(clicked) = self.cached_local_view.get(idx).cloned() else {
                    return;
                };
                let entry_name = clicked.entry.name.clone();
                let entry_is_dir = clicked.entry.is_dir;
                let entry_path = clicked.entry.path;
                if ev.click_count >= 2 {
                    if entry_is_dir {
                        self.navigate_local(entry_path, cx);
                    } else {
                        self.enqueue_local_paths_for_upload(vec![entry_path], cx);
                    }
                } else if ev.modifiers.shift
                    && let Some(anchor) = &self.local_anchor
                    && let Some(a_idx) = self
                        .cached_local_view
                        .iter()
                        .position(|r| &r.entry.name == anchor)
                {
                    let (lo, hi) = if a_idx <= idx { (a_idx, idx) } else { (idx, a_idx) };
                    self.local_selected.clear();
                    for r in &self.cached_local_view[lo..=hi] {
                        self.local_selected.insert(r.entry.name.clone());
                    }
                    self.local_cursor = Some(entry_name);
                } else if multi {
                    if !self.local_selected.remove(&entry_name) {
                        self.local_selected.insert(entry_name.clone());
                    }
                    self.local_anchor = Some(entry_name.clone());
                    self.local_cursor = Some(entry_name);
                } else if self.local_selected.len() > 1 && self.local_selected.contains(&entry_name) {
                    // Defer collapsing multi-selection until mouse-up so dragging an already-
                    // selected row drags the entire selection (matching Finder).
                    self.pending_plain_click = Some((PaneSide::Local, entry_name));
                } else {
                    self.local_selected.clear();
                    self.local_selected.insert(entry_name.clone());
                    self.local_anchor = Some(entry_name.clone());
                    self.local_cursor = Some(entry_name);
                    if !entry_is_dir {
                        native_menu::update_quick_look_if_visible(&entry_path);
                    }
                }
            }
        }
        cx.notify();
    }

    fn clear_selection_for(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        self.pending_plain_click = None;
        let changed = match side {
            PaneSide::Remote => {
                let had = !self.remote_selected.is_empty();
                self.remote_selected.clear();
                self.remote_anchor = None;
                self.remote_cursor = None;
                had
            }
            PaneSide::Local => {
                let had = !self.local_selected.is_empty();
                self.local_selected.clear();
                self.local_anchor = None;
                self.local_cursor = None;
                had
            }
        };
        if changed {
            cx.notify();
        }
    }

    fn is_row_selected(&self, side: PaneSide, idx: usize) -> bool {
        match side {
            PaneSide::Remote => self
                .cached_remote_view
                .get(idx)
                .is_some_and(|r| self.remote_selected.contains(&r.entry.name)),
            PaneSide::Local => self
                .cached_local_view
                .get(idx)
                .is_some_and(|r| self.local_selected.contains(&r.entry.name)),
        }
    }

    fn snapshot_selection(&self, side: PaneSide) -> HashSet<String> {
        match side {
            PaneSide::Remote => self.remote_selected.clone(),
            PaneSide::Local => self.local_selected.clone(),
        }
    }

    fn apply_marquee_selection(
        &mut self,
        side: PaneSide,
        range: Option<std::ops::Range<usize>>,
        additive: bool,
        base: &HashSet<String>,
        cx: &mut Context<Self>,
    ) {
        self.pending_plain_click = None;
        let mut next: HashSet<String> = if additive {
            base.clone()
        } else {
            HashSet::new()
        };
        let mut first_name: Option<String> = None;
        let mut last_name: Option<String> = None;

        if let Some(r) = range {
            match side {
                PaneSide::Remote => {
                    let end = r.end.min(self.cached_remote_view.len());
                    for row in &self.cached_remote_view[r.start.min(end)..end] {
                        let name = &row.entry.name;
                        if first_name.is_none() {
                            first_name = Some(name.clone());
                        }
                        last_name = Some(name.clone());
                        if additive {
                            if !next.remove(name) {
                                next.insert(name.clone());
                            }
                        } else {
                            next.insert(name.clone());
                        }
                    }
                }
                PaneSide::Local => {
                    let end = r.end.min(self.cached_local_view.len());
                    for row in &self.cached_local_view[r.start.min(end)..end] {
                        let name = &row.entry.name;
                        if first_name.is_none() {
                            first_name = Some(name.clone());
                        }
                        last_name = Some(name.clone());
                        if additive {
                            if !next.remove(name) {
                                next.insert(name.clone());
                            }
                        } else {
                            next.insert(name.clone());
                        }
                    }
                }
            }
        }

        let changed = match side {
            PaneSide::Remote => {
                if self.remote_selected != next {
                    self.remote_selected = next;
                    self.remote_anchor = first_name;
                    self.remote_cursor = last_name;
                    true
                } else {
                    false
                }
            }
            PaneSide::Local => {
                if self.local_selected != next {
                    self.local_selected = next;
                    self.local_anchor = first_name;
                    self.local_cursor = last_name;
                    true
                } else {
                    false
                }
            }
        };
        if changed {
            cx.notify();
        }
    }

    fn handle_file_row_left_mouse_up(&mut self, side: PaneSide, cx: &mut Context<Self>) {
        if let Some((pending_side, entry_name)) = self.pending_plain_click.take()
            && pending_side == side
        {
            match side {
                PaneSide::Remote => {
                    self.remote_selected.clear();
                    self.remote_selected.insert(entry_name.clone());
                    self.remote_anchor = Some(entry_name.clone());
                    self.remote_cursor = Some(entry_name);
                }
                PaneSide::Local => {
                    self.local_selected.clear();
                    self.local_selected.insert(entry_name.clone());
                    self.local_anchor = Some(entry_name.clone());
                    self.local_cursor = Some(entry_name);
                }
            }
            cx.notify();
        }
    }

    fn build_drag_payload(&self, side: PaneSide) -> Option<SftpDragPayload> {
        match side {
            PaneSide::Remote => {
                let entries: Vec<SftpEntry> = self
                    .cached_remote_view
                    .iter()
                    .filter(|r| self.remote_selected.contains(&r.entry.name))
                    .map(|r| r.entry.clone())
                    .collect();
                let first = entries.first()?;
                let primary_label = first.display_name();
                let primary_is_dir = first.is_dir;
                let count = entries.len();
                Some(SftpDragPayload {
                    source_side: PaneSide::Remote,
                    items: SftpDragItems::Remote {
                        remote_base: self.remote_path.clone(),
                        entries,
                        session: self.browse_session.clone_for_worker(),
                        max_concurrent: self.max_concurrent_transfers(),
                        worker_tx: self.worker_tx.clone(),
                    },
                    primary_label,
                    primary_is_dir,
                    count,
                    theme: self.theme.clone(),
                    ui_font_family: self.ui_font_family.clone(),
                })
            }
            PaneSide::Local => {
                let selected: Vec<&CachedLocalRow> = self
                    .cached_local_view
                    .iter()
                    .filter(|r| self.local_selected.contains(&r.entry.name))
                    .collect();
                let first = selected.first()?;
                let primary_label = first.entry.display_name();
                let primary_is_dir = first.entry.is_dir;
                let count = selected.len();
                let paths: Vec<(PathBuf, bool)> = selected
                    .into_iter()
                    .map(|r| (r.entry.path.clone(), r.entry.is_dir))
                    .collect();
                Some(SftpDragPayload {
                    source_side: PaneSide::Local,
                    items: SftpDragItems::Local { paths },
                    primary_label,
                    primary_is_dir,
                    count,
                    theme: self.theme.clone(),
                    ui_font_family: self.ui_font_family.clone(),
                })
            }
        }
    }

    fn resolve_folder_at_window_pos(
        &self,
        target_side: PaneSide,
        position: Point<Pixels>,
        cx: &App,
    ) -> Option<(usize, String, String)> {
        match target_side {
            PaneSide::Remote => {
                let row_idx = self.remote_list_view.read(cx).row_index_at_window_pos(position);
                row_idx.and_then(|idx| {
                    let row = self.cached_remote_view.get(idx)?;
                    if row.entry.is_dir {
                        Some((idx, row.entry.name.clone(), row.entry.display_name()))
                    } else {
                        None
                    }
                })
            }
            PaneSide::Local => {
                let row_idx = self.local_list_view.read(cx).row_index_at_window_pos(position);
                row_idx.and_then(|idx| {
                    let row = self.cached_local_view.get(idx)?;
                    if row.entry.is_dir && !row.entry.is_symlink {
                        Some((idx, row.entry.name.clone(), row.entry.display_name()))
                    } else {
                        None
                    }
                })
            }
        }
    }

    fn current_dir_display(&self, side: PaneSide) -> String {
        match side {
            PaneSide::Remote => self
                .remote_path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "/".to_string()),
            PaneSide::Local => self
                .local_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| self.local_path.display().to_string()),
        }
    }

    fn update_drop_target(
        &mut self,
        target_side: PaneSide,
        position: Point<Pixels>,
        item_count: usize,
        cx: &mut Context<Self>,
    ) {
        let folder_hit = self.resolve_folder_at_window_pos(target_side, position, cx);

        let items_word = if item_count == 1 {
            "1 item".to_string()
        } else {
            format!("{item_count} items")
        };
        let (folder_row_idx, folder_name, dest_display) = match folder_hit {
            Some((idx, raw_name, disp)) => (Some(idx), Some(raw_name), disp),
            None => (None, None, self.current_dir_display(target_side)),
        };
        let label = match target_side {
            PaneSide::Remote => format!("↑ Upload {items_word} to {dest_display}"),
            PaneSide::Local => format!("↓ Download {items_word} to {dest_display}"),
        };
        let next = DropTargetState {
            side: target_side,
            folder_row_idx,
            folder_name,
            label,
        };
        if self.drop_target.as_ref() != Some(&next) {
            self.drop_target = Some(next);
            cx.notify();
        }
    }

    fn clear_drop_target_for(&mut self, side: Option<PaneSide>, cx: &mut Context<Self>) {
        let should_clear = match (side, &self.drop_target) {
            (None, Some(_)) => true,
            (Some(s), Some(dt)) => dt.side == s,
            _ => false,
        };
        if should_clear {
            self.drop_target = None;
            cx.notify();
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn begin_native_drag(
        &mut self,
        payload: SftpDragPayload,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.native_drag_active {
            return;
        }
        self.pending_plain_click = None;
        self.ensure_filtered_views_fresh();

        let target_side = match payload.items {
            SftpDragItems::Remote { .. } => PaneSide::Local,
            SftpDragItems::Local { .. } => PaneSide::Remote,
        };
        let target_bounds = match target_side {
            PaneSide::Local => *self.local_pane_bounds.borrow(),
            PaneSide::Remote => *self.remote_pane_bounds.borrow(),
        };
        let target_spec = target_bounds.map(|pane_bounds| {
            let folder_rows = match target_side {
                PaneSide::Local => self
                    .local_list_view
                    .read(cx)
                    .visible_folder_hitboxes_local(&self.cached_local_view),
                PaneSide::Remote => self
                    .remote_list_view
                    .read(cx)
                    .visible_folder_hitboxes_remote(&self.cached_remote_view),
            };
            let accent = self.theme.accent.to_rgb();
            let accent_fg = self.theme.accent_fg.to_rgb();
            NativeDropTargetSpec {
                target_side,
                pane_bounds,
                current_dir_display: self.current_dir_display(target_side),
                folder_rows,
                accent_rgba: [
                    f64::from(accent.r),
                    f64::from(accent.g),
                    f64::from(accent.b),
                    f64::from(accent.a),
                ],
                accent_fg_rgba: [
                    f64::from(accent_fg.r),
                    f64::from(accent_fg.g),
                    f64::from(accent_fg.b),
                    f64::from(accent_fg.a),
                ],
            }
        });

        #[cfg(target_os = "windows")]
        let on_hover: Option<NativeHoverCallback> = {
            let weak = cx.entity().downgrade();
            let mut async_cx = cx.to_async();
            let item_count = payload.count;
            Some(Box::new(move |hover: Option<(PaneSide, Point<Pixels>)>| {
                let _ = weak.update(&mut async_cx, |this, cx| match hover {
                    Some((target_side, pos)) => {
                        this.update_drop_target(target_side, pos, item_count, cx);
                    }
                    None => {
                        this.clear_drop_target_for(None, cx);
                    }
                });
            }))
        };
        #[cfg(not(target_os = "windows"))]
        let on_hover: Option<NativeHoverCallback> = None;

        let Some(rx) = start_native_drag(window, payload, target_spec, on_hover, cx) else {
            return;
        };
        self.native_drag_active = true;
        self._native_drag_task = Some(cx.spawn_in(window, async move |weak, cx| {
            while let Ok(ev) = rx.recv().await {
                let is_end = matches!(ev, NativeDragEvent::Ended);
                let _ = weak.update(cx, |this, cx| match ev {
                    NativeDragEvent::DropOnTarget {
                        target_side,
                        target_folder,
                        payload,
                    } => {
                        this.drop_target = None;
                        this.handle_internal_drop_to_folder(
                            *payload,
                            target_side,
                            target_folder,
                            cx,
                        );
                    }
                    NativeDragEvent::Ended => {
                        this.native_drag_active = false;
                        this.clear_drop_target_for(None, cx);
                    }
                });
                if is_end {
                    break;
                }
            }
            let _ = weak.update(cx, |this, cx| {
                this.native_drag_active = false;
                this.clear_drop_target_for(None, cx);
            });
        }));
        cx.notify();
    }

    #[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
    fn handle_internal_drop(
        &mut self,
        payload: SftpDragPayload,
        target_side: PaneSide,
        cx: &mut Context<Self>,
    ) {
        let target_folder = self
            .drop_target
            .take()
            .filter(|dt| dt.side == target_side)
            .and_then(|dt| dt.folder_name);
        self.handle_internal_drop_to_folder(payload, target_side, target_folder, cx);
    }

    fn handle_internal_drop_to_folder(
        &mut self,
        payload: SftpDragPayload,
        target_side: PaneSide,
        target_folder: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.pending_plain_click = None;

        match (payload.items, target_side) {
            (SftpDragItems::Remote { remote_base, entries, .. }, PaneSide::Local) => {
                let target_dir = target_folder.map(|folder| self.local_path.join(folder));
                self.enqueue_remote_entries_for_download_to(
                    entries,
                    Some(remote_base),
                    target_dir,
                    cx,
                );
            }
            (SftpDragItems::Local { paths }, PaneSide::Remote) => {
                let target_dir =
                    target_folder.map(|folder| join_remote_path(&self.remote_path, &folder));
                let local_paths: Vec<PathBuf> = paths.into_iter().map(|(p, _)| p).collect();
                self.enqueue_local_paths_for_upload_to(local_paths, target_dir, cx);
            }
            _ => {
                cx.notify();
            }
        }
    }

    fn handle_external_paths_drop(
        &mut self,
        paths: Vec<PathBuf>,
        drop_pos: Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        let live_folder = self
            .resolve_folder_at_window_pos(PaneSide::Remote, drop_pos, cx)
            .map(|(_, raw_name, _)| raw_name);
        let fallback_folder = self
            .drop_target
            .take()
            .filter(|dt| dt.side == PaneSide::Remote)
            .and_then(|dt| dt.folder_name);
        let target_folder = live_folder.or(fallback_folder);
        let target_dir = target_folder.map(|folder| join_remote_path(&self.remote_path, &folder));
        self.enqueue_local_paths_for_upload_to(paths, target_dir, cx);
    }

    fn handle_file_row_right_click(
        &mut self,
        side: PaneSide,
        idx: usize,
        ev: &gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus_handle.focus(window, cx);
        self.focused_pane = side;
        self.log_focused = false;
        self.active_field = ActiveTextField::None;

        let (name_for_ctx, entry_is_dir) = match side {
            PaneSide::Remote => {
                let Some(clicked) = self.cached_remote_view.get(idx) else {
                    return;
                };
                let name = clicked.entry.name.clone();
                let is_dir = clicked.entry.is_dir;
                if !self.remote_selected.contains(&name) {
                    self.remote_selected.clear();
                    self.remote_selected.insert(name.clone());
                    self.remote_anchor = Some(name.clone());
                    self.remote_cursor = Some(name.clone());
                }
                (name, is_dir)
            }
            PaneSide::Local => {
                let Some(clicked) = self.cached_local_view.get(idx) else {
                    return;
                };
                let name = clicked.entry.name.clone();
                let is_dir = clicked.entry.is_dir;
                if !self.local_selected.contains(&name) {
                    self.local_selected.clear();
                    self.local_selected.insert(name.clone());
                    self.local_anchor = Some(name.clone());
                    self.local_cursor = Some(name.clone());
                }
                (name, is_dir)
            }
        };

        self.open_context_menu(
            side,
            Some(name_for_ctx),
            entry_is_dir,
            ev.position,
            window,
            cx,
        );
    }

    fn activate_selected_in_focused_pane(&mut self, cx: &mut Context<Self>) {
        match self.focused_pane {
            PaneSide::Remote => {
                let selected: Vec<SftpEntry> = self
                    .filtered_remote_entries()
                    .into_iter()
                    .filter(|e| self.remote_selected.contains(&e.name))
                    .collect();
                if selected.len() == 1 && selected[0].is_dir {
                    let next = join_remote_path(&self.remote_path, &selected[0].name);
                    self.navigate_remote(next, cx);
                } else if !selected.is_empty() {
                    self.enqueue_remote_entries_for_download(selected, cx);
                }
            }
            PaneSide::Local => {
                let selected: Vec<LocalEntry> = self
                    .filtered_local_entries()
                    .into_iter()
                    .filter(|e| self.local_selected.contains(&e.name))
                    .collect();
                if selected.len() == 1 && selected[0].is_dir {
                    self.navigate_local(selected[0].path.clone(), cx);
                } else if !selected.is_empty() {
                    let paths = selected.into_iter().map(|e| e.path).collect();
                    self.enqueue_local_paths_for_upload(paths, cx);
                }
            }
        }
    }

}

impl Render for SftpBrowserView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let _perf = crate::perf::span("sftp.render");
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }
        if !self.native_drag_active && !cx.has_active_drag() && self.drop_target.is_some() {
            self.drop_target = None;
        }
        self.ensure_filtered_views_fresh();

        let theme = self.theme.clone();
        let active_transfers = self.active_transfer_count();
        let next_progress_milli: Option<u16> = if active_transfers > 0 {
            self.queue_eta_summary().and_then(|(done, total, _, _)| {
                if total > 0 {
                    // Quantize to 0.5% steps (5/1000) so Dock/Taskbar redraws stay lightweight.
                    let raw = ((done as f64 / total as f64).clamp(0.0, 1.0) * 1000.0).round() as u16;
                    Some((raw / 5) * 5)
                } else {
                    None
                }
            })
        } else {
            None
        };
        if next_progress_milli != self.last_os_progress_milli {
            self.last_os_progress_milli = next_progress_milli;
            native_menu::set_transfer_progress(
                Some(window),
                next_progress_milli.map(|m| f64::from(m) / 1000.0),
            );
        }
        let filter_active = self.active_field == ActiveTextField::Filter;
        let filter_weak = cx.entity().downgrade();

        let (conn_dot, conn_label) = match self.conn_status {
            ConnectionStatus::Connected => (theme.status_active, "Connected"),
            ConnectionStatus::Connecting => (Hsla::from(rgb(0x60a5fa)), "Connecting…"),
            ConnectionStatus::Error => (Hsla::from(rgb(0xe06c75)), "Disconnected"),
        };

        let left_side = if self.swap_panes {
            PaneSide::Local
        } else {
            PaneSide::Remote
        };
        let right_side = if self.swap_panes {
            PaneSide::Remote
        } else {
            PaneSide::Local
        };

        let tool_btn = |id: &'static str, label: String, active: bool| {
            div()
                .id(id)
                .px(px(9.0))
                .h(px(26.0))
                .rounded(px(6.0))
                .border_1()
                .border_color(if active {
                    theme.accent.opacity(0.6)
                } else {
                    theme.chrome_border
                })
                .bg(if active {
                    theme.button_hover_bg
                } else {
                    theme.tab_hover_bg
                })
                .flex()
                .items_center()
                .gap(px(5.0))
                .text_size(px(11.5))
                .text_color(if active {
                    theme.text_primary
                } else {
                    theme.text_secondary
                })
                .cursor_pointer()
                .hover(|h| {
                    h.bg(theme.button_hover_bg)
                        .text_color(theme.text_primary)
                })
                .child(label)
        };

        div()
            .id("sftp-browser-root")
            .track_focus(&self.focus_handle)
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.pending_plain_click = None;
                    if this.drop_target.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_down(
                MouseButton::Navigate(gpui::NavigationDirection::Back),
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.context_menu = None;
                    this.go_back(this.focused_pane, cx);
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Navigate(gpui::NavigationDirection::Forward),
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.context_menu = None;
                    this.go_forward(this.focused_pane, cx);
                    cx.stop_propagation();
                }),
            )
            .on_action(cx.listener(|this, _: &Copy, _, cx| {
                if this.active_field == ActiveTextField::None && this.has_log_selection() {
                    this.copy_log_selection(cx);
                }
            }))
            .on_key_down(cx.listener(Self::on_key_down))
            .relative()
            .size_full()
            .bg(theme.pane_canvas_bg())
            .font_family(self.ui_font_family.clone())
            .flex()
            .flex_col()
            .overflow_hidden()
            // Top SFTP toolbar
            .child(
                div()
                    .flex_none()
                    .h(px(42.0))
                    .px(px(12.0))
                    .bg(theme.chrome_bg)
                    .border_b_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .child(div().w(px(7.0)).h(px(7.0)).rounded_full().bg(conn_dot))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .whitespace_nowrap()
                                    .child(self.display_host.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .whitespace_nowrap()
                                    .child(conn_label),
                            )
                            .when(self.conn_status == ConnectionStatus::Error, |bar| {
                                bar.child(
                                    div()
                                        .id("sftp-toolbar-reconnect")
                                        .px(px(8.0))
                                        .h(px(24.0))
                                        .rounded(px(5.0))
                                        .bg(theme.accent)
                                        .flex()
                                        .items_center()
                                        .text_size(px(11.0))
                                        .text_color(theme.accent_fg)
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.reconnect_remote(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Reconnect"),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(div().w(px(176.0)).child(render_text_field(
                                "sftp-filter-input",
                                &self.filter_buf,
                                "Filter files…",
                                filter_active,
                                TextFieldStyle {
                                    font_family: self.ui_font_family.clone(),
                                    font_size: px(11.5),
                                    height: px(26.0),
                                    padding_x: px(8.0),
                                    radius: px(6.0),
                                    bg: theme.modal_input_bg(),
                                    border: theme.chrome_border,
                                    focused_border: theme.accent,
                                    text_color: theme.text_primary,
                                    placeholder_color: theme.text_muted,
                                    caret_color: theme.accent,
                                    selection_bg: theme.accent.opacity(0.32),
                                    masked: false,
                                },
                                move |window, cx| {
                                    if let Some(e) = filter_weak.upgrade() {
                                        e.update(cx, |this, cx| {
                                            this.active_field = ActiveTextField::Filter;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            )))
                            .child(
                                tool_btn("sftp-swap-btn", "⇄".to_string(), false).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.swap_panes = !this.swap_panes;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child(
                                tool_btn(
                                    "sftp-hidden-btn",
                                    ".* Hidden".to_string(),
                                    self.show_hidden,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.show_hidden = !this.show_hidden;
                                        this.remote_view_dirty = true;
                                        this.local_view_dirty = true;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                            )
                            .child({
                                let queue_busy = active_transfers > 0
                                    || self.remote_scans_in_flight > 0
                                    || self.local_scans_in_flight > 0;
                                let queue_open =
                                    self.dock_open && self.dock_tab == DockTab::Queue;
                                let queue_failed = !queue_busy && self.queue_counts.failed > 0;
                                let danger_color: Hsla = if theme.is_ui_dark() {
                                    rgb(0xe06c75).into()
                                } else {
                                    rgb(0xdc2626).into()
                                };
                                let (q_bg, q_border, q_fg, dot_color) = if queue_busy {
                                    (
                                        theme.accent.opacity(0.18),
                                        theme.accent,
                                        theme.accent,
                                        Some(theme.accent),
                                    )
                                } else if queue_failed && !queue_open {
                                    (
                                        danger_color.opacity(0.14),
                                        danger_color.opacity(0.75),
                                        danger_color,
                                        Some(danger_color),
                                    )
                                } else if queue_open {
                                    (
                                        theme.button_hover_bg,
                                        theme.accent.opacity(0.6),
                                        theme.text_primary,
                                        None,
                                    )
                                } else {
                                    (
                                        theme.tab_hover_bg,
                                        theme.chrome_border,
                                        theme.text_secondary,
                                        None,
                                    )
                                };
                                div()
                                    .id("sftp-queue-toggle")
                                    .px(px(9.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(q_border)
                                    .bg(q_bg)
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .text_size(px(11.5))
                                    .text_color(q_fg)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(if queue_busy {
                                            theme.accent.opacity(0.26)
                                        } else {
                                            theme.button_hover_bg
                                        })
                                        .text_color(if queue_busy {
                                            theme.accent
                                        } else {
                                            theme.text_primary
                                        })
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            if this.dock_open && this.dock_tab == DockTab::Queue {
                                                this.dock_open = false;
                                            } else {
                                                this.dock_open = true;
                                                this.dock_tab = DockTab::Queue;
                                            }
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .when_some(dot_color, |btn, color| {
                                        btn.child(
                                            div()
                                                .w(px(6.0))
                                                .h(px(6.0))
                                                .rounded_full()
                                                .bg(color),
                                        )
                                    })
                                    .child("↑↓ Queue")
                            })
                            .child(
                                tool_btn(
                                    "sftp-log-toggle",
                                    if self.has_unread_log_error {
                                        "Log •".to_string()
                                    } else {
                                        "Log".to_string()
                                    },
                                    self.dock_open && self.dock_tab == DockTab::Log,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        if this.dock_open && this.dock_tab == DockTab::Log {
                                            this.dock_open = false;
                                        } else {
                                            this.dock_open = true;
                                            this.dock_tab = DockTab::Log;
                                            this.has_unread_log_error = false;
                                        }
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                            ),
                    ),
            )
            // Optional local-edit watch / auto-upload banner
            .when_some(self.render_edit_watch_banner(cx), |root, banner| {
                root.child(banner)
            })
            // Dual-pane file browser canvas
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .p(px(8.0))
                    .flex()
                    .flex_row()
                    .gap(px(8.0))
                    .overflow_hidden()
                    .child(self.render_pane(left_side, cx))
                    .child(self.render_pane(right_side, cx)),
            )
            // Optional collapsible Transfer Queue / Activity Log dock
            .when(self.dock_open, |root| root.child(self.render_dock(cx)))
            // Persistent compact bottom status bar with live activity + progress indicator
            .child(self.render_status_bar(cx))
            // Context menu overlay
            .when_some(self.context_menu.clone(), |root, state| {
                root.child(self.render_context_menu(state, window, cx))
            })
            // Path breadcrumb dropdown overlay
            .when_some(self.path_menu.clone(), |root, state| {
                root.child(self.render_path_menu(state, cx))
            })
            // Column visibility & sort options fallback overlay (Windows/Linux)
            .when_some(self.column_menu, |root, pos| {
                root.child(self.render_column_menu(pos, cx))
            })
            // Dialog overlay (New Folder / Rename / chmod / Confirm Delete)
            .when_some(self.dialog.clone(), |root, dialog| {
                root.child(self.render_dialog(dialog, cx))
            })
            // Conflict resolution dialog
            .when_some(self.active_conflict.clone(), |root, info| {
                root.child(self.render_conflict_modal(info, cx))
            })
    }
}
